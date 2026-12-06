"""Location of user data and editable resources, independent of cwd."""
from pathlib import Path
import sys
import unicodedata


def application_root():
    return Path(sys.executable).resolve().parent if getattr(sys, 'frozen', False) else Path(__file__).resolve().parent.parent


def installation_path_warning(root):
    """Advisory only: Windows Ghidra launchers may fail in Cyrillic paths."""
    path = str(root)
    if not any('CYRILLIC' in unicodedata.name(char, '') for char in path):
        return ''
    return (
        'В пути к RVATrace обнаружены символы кириллицы:\n'
        + path
        + '\n\nВ некоторых случаях Ghidra может не запуститься или пропустить '
          'отдельные этапы анализа, что снизит надёжность результатов.\n\n'
          'Рекомендуется перенести всю папку RVATrace в путь без кириллицы, '
          'например C:\\RVATrace или E:\\RVATrace.\n\n'
          'Это предупреждение не запрещает работу приложения.'
    )


def ghidra_scripts_dir():
    # Deliberately external: Ghidra sees ordinary, editable files in both modes.
    return application_root() / 'ghidra_scripts'


def qt_resource_dir():
    root = application_root()
    return root / 'resources' / 'qt_ui' if getattr(sys, 'frozen', False) else root / 'app' / 'ui' / 'qt_ui'
