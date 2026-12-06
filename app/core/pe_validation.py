"""Read-only validation of the reference TOML against the chosen known PE file."""
import csv
from pathlib import Path
import struct

from app.core.reference_audit import parse_reference
from app.analysis.feature_validation import locate_reference_rva, alias_groups


def read_pe_architecture(path):
    """Inspect only PE headers; safe to call synchronously during preflight."""
    with Path(path).open('rb') as fp:
        size = fp.seek(0, 2)
        fp.seek(0)
        dos = fp.read(64)
        if len(dos) != 64 or dos[:2] != b'MZ':
            raise ValueError('Файл не является PE (нет заголовка MZ)')
        offset, = struct.unpack_from('<I', dos, 0x3C)
        if offset < 64 or offset + 26 > size:
            raise ValueError('Неверное смещение заголовка PE')
        fp.seek(offset)
        header = fp.read(26)
        if len(header) != 26 or header[:4] != b'PE\0\0':
            raise ValueError('Неверный заголовок PE')
        machine, sections, _, _, _, optional_size, _ = struct.unpack_from('<HHIIIHH', header, 4)
        magic, = struct.unpack_from('<H', header, 24)
        if magic not in (0x10B, 0x20B) or optional_size < 64:
            raise ValueError('Неподдерживаемый или неполный OptionalHeader PE')
        if offset + 24 + optional_size + sections * 40 > size:
            raise ValueError('Повреждён заголовок или таблица секций PE')
        bits = 64 if magic == 0x20B else 32
        # Recognized architectures must agree with the PE optional-header type.
        expected = {0x14C: 32, 0x8664: 64, 0x1C0: 32, 0x1C4: 32, 0xAA64: 64, 0x200: 64}
        if machine in expected and expected[machine] != bits:
            raise ValueError('Архитектура PE не соответствует типу OptionalHeader')
        return machine, bits


ARCHITECTURE_WARNING_PREFIX = 'Архитектура DLL:'


def architecture_label(architecture):
    machine, bits = architecture
    name = {0x14C: 'x86', 0x8664: 'x64', 0x1C0: 'ARM', 0x1C4: 'ARMNT',
            0xAA64: 'ARM64', 0x200: 'IA64'}.get(machine, f'Machine 0x{machine:04X}')
    return f'{name} ({bits} бит)'


def architecture_warnings(known, target, interface_requested=False):
    messages = []
    if known != target:
        messages.append(f'{ARCHITECTURE_WARNING_PREFIX} известная — {architecture_label(known)}, '
                        f'новая — {architecture_label(target)}. Результаты могут быть ненадёжными.')
    if interface_requested and (known != (0x8664, 64) or target != (0x8664, 64)):
        messages.append(f'{ARCHITECTURE_WARNING_PREFIX} интерфейсный экспорт рассчитан на x64 PE32+; '
                        'этот этап может быть недоступен.')
    return messages


class PEImage:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        b = self.data
        if len(b) < 0x100 or b[:2] != b'MZ':
            raise ValueError('Эталонная DLL не является PE (нет MZ)')
        peoff, = struct.unpack_from('<I', b, 0x3C)
        if peoff + 24 > len(b) or b[peoff:peoff + 4] != b'PE\0\0':
            raise ValueError('Эталонная DLL: неверный заголовок PE')
        self.machine, count, _, _, _, optional_size, _ = struct.unpack_from('<HHIIIHH', b, peoff + 4)
        optional = peoff + 24
        magic, = struct.unpack_from('<H', b, optional)
        if magic not in (0x10B, 0x20B):
            raise ValueError('Неподдерживаемый OptionalHeader PE')
        if optional_size < 64 or optional + optional_size > len(b):
            raise ValueError('Неполный OptionalHeader PE')
        self.header_size, = struct.unpack_from('<I', b, optional + 60)
        # PE32 image base at +28, PE32+ image base at +24.
        if magic == 0x20B:
            self.image_base, = struct.unpack_from('<Q', b, optional + 24)
        else:
            self.image_base, = struct.unpack_from('<I', b, optional + 28)
        self.sections = []
        start = optional + optional_size
        for i in range(count):
            p = start + i * 40
            if p + 40 > len(b):
                raise ValueError('Повреждена таблица секций PE')
            virt_size, virt_rva, raw_size, raw_ptr = struct.unpack_from('<IIII', b, p + 8)
            self.sections.append((virt_rva, max(virt_size, raw_size), raw_ptr, raw_size))

    def read_rva(self, rva, count):
        if rva < 0 or count < 0:
            return None
        if rva < self.header_size:
            return self.data[rva:rva+count] if rva+count <= len(self.data) else None
        for virt_rva, virt_range, raw_ptr, raw_size in self.sections:
            if virt_rva <= rva < virt_rva + virt_range:
                delta = rva - virt_rva
                if delta + count <= raw_size and raw_ptr + delta + count <= len(self.data):
                    return self.data[raw_ptr + delta:raw_ptr + delta + count]
                return None
        return None


def validate_reference(known_dll, reference_toml, old_inventory, output_file, return_rows=False, location_hints=None):
    refs = parse_reference(reference_toml)
    pe = PEImage(known_dll)
    alias_map = alias_groups(refs)
    location_hints = location_hints or {}
    rows = []
    for r in refs:
        parts = r['signature'].split()
        actual = pe.read_rva(r['old_rva'], len(parts))
        if actual is None:
            state = 'UNREADABLE_RVA'
        elif any(part != '??' and int(part, 16) != byte for part, byte in zip(parts, actual)):
            state = 'SIGNATURE_MISMATCH'
        else:
            state = 'SIGNATURE_MATCH'
        location = locate_reference_rva(r['old_rva'], old_inventory)
        owners = location['owners']
        owner = owners[0] if len(owners) == 1 else None
        rows.append({
            'section': r['section'], 'name': r['name'], 'reference_rva': r['old_rva_text'],
            'signature_check': state,
            'ghidra_function_start': 'YES' if location['status'] == 'FUNCTION_START' else 'NO',
            'ghidra_location': location['status'],
            'user_location_hint': location_hints.get(r['section'], ''),
            'interpreted_location': ('USER_INTERIOR_GHIDRA_START' if
                                     location_hints.get(r['section']) == 'INSIDE_FUNCTION' and
                                     location['status'] == 'FUNCTION_START' else location['status']),
            'owner_function_rva': owner['rva'] if owner else '',
            'owner_function_name': owner['name'] if owner else '',
            'offset_inside_function': (hex(owner['offset']) if owner and owner['offset'] else ''),
            'source_aliases': '; '.join(alias_map.get(r['old_rva'], [])),
            'signature_bytes': len(parts), 'wildcards': r['signature_wildcards']
        })
    output_file = Path(output_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = output_file.with_name(output_file.name + '.partial')
    with tmp.open('w', encoding='utf-8-sig', newline='') as fp:
        w = csv.DictWriter(fp, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    tmp.replace(output_file)
    summary = {
        'reference_entries': len(rows),
        'unique_rvas': len({r['old_rva'] for r in refs}),
        'alias_groups': len(alias_map),
        'signature_match': sum(x['signature_check'] == 'SIGNATURE_MATCH' for x in rows),
        'signature_mismatch': sum(x['signature_check'] == 'SIGNATURE_MISMATCH' for x in rows),
        'unreadable_rva': sum(x['signature_check'] == 'UNREADABLE_RVA' for x in rows),
        'ghidra_function_start': sum(x['ghidra_location'] == 'FUNCTION_START' for x in rows),
        'ghidra_inside_function': sum(x['ghidra_location'] == 'INSIDE_FUNCTION' for x in rows),
        'ghidra_unknown_body': sum(x['ghidra_location'] == 'BODY_RANGES_UNAVAILABLE' for x in rows),
        'user_interior_hints': sum(x['user_location_hint'] == 'INSIDE_FUNCTION' for x in rows),
        'note': ('INSIDE_FUNCTION — допустимое расположение: смещение нельзя автоматически переносить '
                 'между версиями. Повторяющиеся RVA могут быть намеренными псевдонимами.')
    }
    return (summary, rows) if return_rows else summary
