"""RVATrace — Qt interface."""
from app.ui.qt_widgets import LocalLineEdit
import sys, time
from datetime import datetime
from pathlib import Path
from queue import Empty
from PySide6.QtCore import QTimer, QUrl, Qt, QEvent, QSignalBlocker
from PySide6.QtGui import QFont, QDesktopServices, QShortcut, QKeySequence
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QFrame,QHBoxLayout,
    QTabWidget,QSizePolicy,QCheckBox,QProgressBar,QLineEdit,QPlainTextEdit,
    QFileDialog,QPushButton,QLayout,QComboBox)
from app.ui.qt_dialogs import QMessageBox, install_translations
from app.ui.qt_ui.components import (BASE,CATALOG,button,label,column,row,card,scroll_page,
    mode_picker,CurrentStack,Disclosure)
from app.ui.qt_backend import (DEFAULTS,prepare_request,AnalysisOperation,import_settings)
from app.ui.qt_export import ExportOperation
from app.ui.qt_read_tasks import LatestRead, read_history, read_export
from app.ui.qt_log_tools import important
from app.ui.qt_log_view import LogView
from app.ui.qt_paths import PathEdit
from app.ui.qt_theme import manager as theme_manager
from app.ui.qt_theme_data import normalize_mode, MODES
from app.ui.qt_widgets import VisiblePageStack
from app.ui.qt_cache_page import CachePage
from app.ui.qt_results_page import ResultsPage
from app.ui.qt_diagnostics_page import DiagnosticsPage
from app.ui.qt_settings_tools import reset_values, preview, algorithm_tip, protected_cache_paths, restored_rect, format_geometry
from app.ui.shared.algorithm_settings import NAMES
from app.core.pipeline_control import OPTIONS
from app.ui.shared.notification_messages import export_completion_notice
from app.core.analysis_control import PHASES
from app.ui.shared.preferences import load_preferences,save_preferences
from app.ui.shared.path_validation import resolve_path
from app.ui.shared.result_summary import summary_text,STATUS
from app.ui.shared.display_text import display_stage,display_log
from app.core.cache_engine import app_dir

from app.local_setup import startup_defaults
from app.paths import installation_path_warning
from app.version import APP_NAME, APP_VERSION as VERSION
from app.ui.qt_branding import prepare_windows_identity, configure_application
SETTINGS=app_dir()/'qt_settings.json'

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__();self.setWindowTitle(APP_NAME+' v'+VERSION);self.resize(1100,820);self.setMinimumSize(620,480)
        self.fields={};self.main_fields={};self.checks={};self.groups=[];self.log_records=[];self.operation=None;self.terminal=None;self.started=0;self.close_pending=False;self._close_question=False;self._manual_active=False
        self.recent_dirs={};self.export_operation=None;self.current_mode=1;self.mode_states={};self.historical=False;self.run_snapshot=None;self.export_checks={};self.export_values={};self.export_valid={};self.export_terminal=None
        self.base_dir=app_dir();self.settings,warning=load_preferences(SETTINGS,startup_defaults(DEFAULTS,SETTINGS,self.base_dir))
        self.settings['theme']=normalize_mode(self.settings['theme']);self.theme_manager=theme_manager();self.theme_manager.set_mode(self.settings['theme'])
        self._saved=dict(self.settings);self._saving_ready=False;self._maximized=self.settings['window_maximized'];self._normal=None;self._loading_settings=False;self.algorithm_states={}
        central=QWidget();central.setObjectName('shell');self.setCentralWidget(central);shell=column(central,0,0)
        self.tabs=QTabWidget();self.tabs.setDocumentMode(True);shell.addWidget(self.tabs,1)
        self.build_main();self.build_settings();self.results_page=ResultsPage(self);self.tabs.addTab(self.results_page,'Результаты');self.diagnostics_page=DiagnosticsPage(self);self.tabs.addTab(self.diagnostics_page,'Диагностика')
        self.history_read=LatestRead();self.export_read=LatestRead();self.export_key=None;self.history_loading=False
        self.read_timer=QTimer(self);self.read_timer.setInterval(50);self.read_timer.timeout.connect(self.poll_reads)
        self.main_group.button(1).setChecked(True);self.set_mode(1);self.timer=QTimer(self);self.timer.setInterval(60);self.timer.timeout.connect(self.poll)
        self.export_timer=QTimer(self);self.export_timer.setInterval(60);self.export_timer.timeout.connect(self.poll_export)
        self.refresh_timer=QTimer(self);self.refresh_timer.setSingleShot(True);self.refresh_timer.setInterval(200);self.refresh_timer.timeout.connect(self.refresh_export)
        for e in self.main_fields.values():e.textChanged.connect(self.inputs_changed)
        for e in self.fields.values():e.textChanged.connect(self.settings_changed)
        for c in self.checks.values():c.toggled.connect(self.settings_changed)
        self.fields['cache'].textChanged.connect(self.cache_path_changed)
        self.tabs.currentChanged.connect(self.cache_page.activate);self.settings_tabs.currentChanged.connect(self.cache_page.activate)
        self.save_timer=QTimer(self);self.save_timer.setSingleShot(True);self.save_timer.setInterval(350);self.save_timer.timeout.connect(self.save_settings)
        self.preview_timer=QTimer(self);self.preview_timer.setSingleShot(True);self.preview_timer.setInterval(0);self.preview_timer.timeout.connect(self.refresh_algorithm_preview)
        self.restore_window();self._saving_ready=True
        self.set_settings_status(('Не удалось загрузить настройки: '+warning+'. Используются значения по умолчанию.\n' if warning else 'Настройки сохраняются автоматически:\n')+str(SETTINGS))
        self.refresh_algorithm_preview();self.refresh_export();self.tabs.currentChanged.connect(self.diagnostics_page.activate);self.diagnostics_page.refresh()
    def path_field(self,lay,title,key,folder=False,main=False):
        line=QHBoxLayout();line.setSpacing(10);cap=label(title,wrap=True);cap.setMinimumWidth(180);cap.setMaximumWidth(245)
        extension=key.rsplit('.',1)[-1];kind='dir' if folder else {'known':'dll','target':'dll','toml':'toml','interface_toml':'toml','vt':'csv','hints':'json','json':'json','db':'db'}[extension]
        edit=PathEdit('' if main else self.settings[key],kind,self.base_dir);edit.setPlaceholderText('Укажи путь')
        def choose():
            start=resolve_path(edit.text(),self.base_dir)
            if not start or not Path(start).exists():start=self.recent_dirs.get(kind,str(app_dir()))
            elif not folder and Path(start).is_file():start=str(Path(start).parent)
            if folder:chosen=QFileDialog.getExistingDirectory(self,'Выбрать папку',start)
            else:
                extension=key.rsplit('.',1)[-1]
                filters={'known':'DLL / EXE (*.dll *.exe)','target':'DLL / EXE (*.dll *.exe)','toml':'TOML (*.toml)','interface_toml':'TOML (*.toml)','vt':'CSV (*.csv)','hints':'JSON (*.json)','json':'JSON (*.json)','db':'BSim (*.mv.db)'}
                chosen,_=QFileDialog.getOpenFileName(self,'Выбрать файл',start,filters.get(extension,'Все файлы (*)')+';;Все файлы (*)')
            if chosen:
                self.recent_dirs[kind]=chosen if folder else str(Path(chosen).parent);edit.setText(chosen)
        browse=button('',choose,'icon','folder');browse.setToolTip('Выбрать папку' if folder else 'Выбрать файл');browse.setAccessibleName(browse.toolTip());browse.setFixedWidth(38)
        line.addWidget(cap);line.addWidget(edit,1);line.addWidget(browse);lay.addLayout(line)
        (self.main_fields if main else self.fields)[key]=edit
        return edit
    def build_main(self):
        page,lay=scroll_page();self.tabs.addTab(page,'Главная')
        title=QHBoxLayout();title.addWidget(label(APP_NAME,'title'));title.addStretch();lay.addLayout(title)
        w,c=card('Режим анализа');self.main_mode,self.main_group=mode_picker(self.set_mode);c.addWidget(self.main_mode)
        self.pairs=CurrentStack();self.pairs.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Maximum)
        for double in (False,True):
            p=QWidget();l=column(p,0,8)
            if double:
                self.path_field(l,'Новая steamclient','steamclient.target',main=True);self.path_field(l,'Новая steamui','steamui.target',main=True)
                l.addWidget(label('Известные DLL и шаблоны каждой пары — в настройках.','muted',True))
            else:
                self.path_field(l,'Известная DLL','single.known',main=True);self.path_field(l,'Новая DLL','single.target',main=True)
            self.pairs.addWidget(p)
        c.addWidget(self.pairs);lay.addWidget(w);self.inputs_card=w
        w,c=card();top=QHBoxLayout();self.phase=label('Ожидание запуска','section',True);self.percent=label('0%','section');top.addWidget(self.phase,1);top.addWidget(self.percent);c.addLayout(top)
        self.step=label('Укажи входные файлы и настройки Ghidra.','muted',True);c.addWidget(self.step);self.progress=QProgressBar();self.progress.setRange(0,1000);self.progress.setTextVisible(False);self.progress.setValue(0);c.addWidget(self.progress)
        actions=QHBoxLayout();self.start_button=button('Анализировать',self.start_analysis,'primary','play');self.stop_button=button('Остановить',self.stop_analysis,'danger','stop');self.stop_button.setEnabled(False);actions.addWidget(self.start_button);actions.addWidget(self.stop_button);actions.addStretch();self.elapsed=label('Прошло: 00:00:00','muted');actions.addWidget(self.elapsed);c.addLayout(actions);lay.addWidget(w)
        w,c=card('Краткий отчёт');self.summary=label('Анализ ещё не запущен.','muted',True);c.addWidget(self.summary);self.pair_summary=QWidget();pl=QHBoxLayout(self.pair_summary);pl.setContentsMargins(0,0,0,0);self.pair_labels=[]
        for slot in ('steamclient','steamui'):
            p,sl=card(slot);t=label('Ожидает анализа','muted',True);sl.addWidget(t);pl.addWidget(p,1);self.pair_labels.append(t)
        c.addWidget(self.pair_summary);lay.addWidget(w)
        w,c=card('Папка результатов');self.output=PathEdit('','dir',self.base_dir);self.output.setReadOnly(True);self.output.setClearButtonEnabled(False);self.output.setPlaceholderText('Выбери сохранённые результаты или выполни анализ')
        self.choose_results_button=button('Выбрать папку',self.choose_results,icon='folder');c.addLayout(row(self.output,self.choose_results_button))
        self.export_stack=CurrentStack();self.export_stack.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Maximum)
        for double in (False,True):
            p=QWidget();pl=column(p,0,5)
            for slot in (('steamclient','steamui') if double else ('single',)):
                r=QHBoxLayout()
                if double:r.addWidget(label(slot,'section'))
                for fmt,name in (('functions','RVA + SIG' if double else 'Функции (RVA + SIG)'),('interfaces','Интерфейсы' if double else 'Интерфейсы (vtable + wrapper)')):
                    check=QCheckBox(name);check.setChecked(fmt=='functions');check.setEnabled(False);check.toggled.connect(self.update_export_button);self.export_checks[slot,fmt]=check;r.addWidget(check)
                r.addStretch();pl.addLayout(r)
            self.export_stack.addWidget(p)
        c.addWidget(label('Формат экспорта','section'));c.addWidget(self.export_stack)
        self.open_folder_button=button('Открыть папку результатов',self.open_folder,icon='folder');self.open_folder_button.setEnabled(False)
        self.export_button=button('Экспорт TOML',self.start_export,icon='download');self.export_button.setEnabled(False)
        c.addLayout(row(self.export_button,self.open_folder_button,stretch=True));self.export_hint=label('','muted',True);c.addWidget(self.export_hint);lay.addWidget(w);self.export_card=w
        body=QWidget();l=column(body,12,8);tools=QHBoxLayout();self.full_log=False
        self.logmode=button('Обычный журнал',self.toggle_log_mode);tools.addWidget(self.logmode);tools.addWidget(button('Копировать журнал',lambda:QApplication.clipboard().setText(self.log.toPlainText()),icon='copy'));tools.addWidget(button('Найти',self.open_log_search));tools.addStretch();l.addLayout(tools)
        self.log_search_panel=QWidget();search=QHBoxLayout(self.log_search_panel);search.setContentsMargins(0,0,0,0)
        self.log_search=LocalLineEdit();self.log_search.setPlaceholderText('Поиск по журналу…');self.log_search.setClearButtonEnabled(True);self.log_search.textChanged.connect(lambda:self.log_search_status.clear());search.addWidget(self.log_search,1)
        search.addWidget(button('Назад',lambda:self.find_log(True)));search.addWidget(button('Далее',lambda:self.find_log(False)));search.addWidget(button('Закрыть',self.close_log_search));self.log_search_status=label('','muted');search.addWidget(self.log_search_status);l.addWidget(self.log_search_panel);self.log_search_panel.hide()
        self.log_search.returnPressed.connect(lambda:self.find_log(False))
        self._prev_search=QShortcut(QKeySequence('Shift+Return'),self.log_search);self._prev_search.activated.connect(lambda:self.find_log(True))
        self._escape_search=QShortcut(QKeySequence('Escape'),self.log_search);self._escape_search.activated.connect(self.close_log_search)
        self.log=LogView();self.log.open_search=self.open_log_search;self.log.setObjectName('log');self.log.setMinimumHeight(190);self.log.setMaximumHeight(260);self.log.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap);l.addWidget(self.log)
        self.log_group=Disclosure('Журнал выполнения',body,opened=True);lay.addWidget(self.log_group);lay.addStretch()
    def build_settings(self):
        wrapper=QWidget();outer=column(wrapper,16,10);outer.addWidget(label('Настройки','title'));self.tabs.addTab(wrapper,'Настройки');self.settings_wrapper=wrapper
        self.settings_tabs=QTabWidget();self.settings_tabs.setObjectName('settingsTabs');self.settings_tabs.setDocumentMode(True);outer.addWidget(self.settings_tabs,1)
        s,l=scroll_page();self.settings_tabs.addTab(s,'Основные')
        appearance,al=card('Внешний вид');self.theme_select=QComboBox();self.theme_select.setObjectName('themeSelector');self.theme_select.setAccessibleName('Тема оформления')
        for name,mode in zip(('Светлая','Тёмная','Системная'),MODES):self.theme_select.addItem(name,mode)
        self.theme_select.setCurrentIndex(MODES.index(self.settings['theme']));self.theme_select.setMinimumWidth(150)
        theme_row=QHBoxLayout();theme_row.addWidget(label('Тема оформления'));theme_row.addStretch();theme_row.addWidget(self.theme_select);al.addLayout(theme_row);l.addWidget(appearance)
        self.theme_select.currentIndexChanged.connect(self.theme_changed)
        w,c=card('Расположение файлов')
        for title,key in [('Папка Ghidra','ghidra'),('Папка SHA-256-кэша','cache')]:self.path_field(c,title,key,True)
        c.addWidget(label('Можно использовать существующий кэш.','muted',True));l.addWidget(w);l.addStretch()
        s,l=scroll_page();self.settings_tabs.addTab(s,'Режимы анализа');l.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        w,c=card('Настройки файлов');self.settings_picker,self.settings_group=mode_picker(lambda i:self.settings_pairs.setCurrentIndex(i));self.settings_picker.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed);c.addWidget(self.settings_picker)
        self.settings_pairs=VisiblePageStack()
        fields=(('Эталонный TOML','toml'),('Шаблон интерфейсного TOML','interface_toml'),('Ручные уточнения границ','hints'),('Version Tracking CSV','vt'),('Готовая база BSim','db'),('Готовый BSim JSON','json'))
        for double in (False,True):
            p=QWidget();pl=column(p,0,12)
            for slot in (('steamclient','steamui') if double else ('single',)):
                block,bl=card(slot if double else 'Одна пара DLL');prefix=slot+'.' if double else ''
                if double:self.path_field(bl,'Известная '+slot,prefix+'known')
                for title,key in fields:self.path_field(bl,title+(' (необяз.)' if key!='toml' else ''),prefix+key)
                pl.addWidget(block)
            self.path_field(pl,'Папка результатов двух пар' if double else 'Папка результатов','batch_results_base' if double else 'single_results_base',True)
            self.settings_pairs.addWidget(p)
        c.addWidget(self.settings_pairs);l.addWidget(w,0,Qt.AlignmentFlag.AlignTop);l.addStretch(1)
        s,l=scroll_page();self.settings_tabs.addTab(s,'Алгоритмы');l.addWidget(label('Общие алгоритмы (для обоих режимов)','section'));l.addLayout(row(button('Включить все',lambda:self.set_checks(True)),button('Выключить все',lambda:self.set_checks(False)),button('По умолчанию',lambda:self.set_checks(None)),stretch=True))
        self.algorithm_notice=label('','muted',True);l.addWidget(self.algorithm_notice)
        for group in CATALOG['algorithms']:
            w,c=card(group['title'])
            for a in group['items']:
                check=QCheckBox(a['name']);check.setChecked(self.settings[a['key']]);check.setToolTip(a['english']+' — '+a['description']);self.checks[a['key']]=check;state=label('','muted',True);self.algorithm_states[a['key']]=state;c.addLayout(row(check,state,stretch=True))
            l.addWidget(w)
        l.addStretch()
        # Cache table is a model/view, not a collection of individual cell widgets.
        self.cache_page=CachePage(self);self.settings_tabs.addTab(self.cache_page,'Кэш')
        self.settings_footer=QWidget();foot=QHBoxLayout(self.settings_footer);foot.setContentsMargins(0,0,0,0);foot.setSpacing(12)
        self.settings_status=label('','muted',True);self.settings_status.setTextFormat(Qt.TextFormat.PlainText)
        self.settings_status.setAlignment(Qt.AlignmentFlag.AlignLeft|Qt.AlignmentFlag.AlignVCenter)
        self.settings_status.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
        self.reset_button=button('Сбросить настройки',self.reset_settings)
        foot.addWidget(self.settings_status,1);foot.addWidget(self.reset_button,0,Qt.AlignmentFlag.AlignVCenter);outer.addWidget(self.settings_footer)
    def set_settings_status(self,text):
        self.settings_status.setText(text);self.settings_status.setToolTip(text)
    def set_mode(self,i):
        if not hasattr(self,'pairs'):return
        if hasattr(self,'output') and i!=self.current_mode:
            self.cancel_history()
            self.mode_states[self.current_mode]=self.capture_mode()
            self.current_mode=i
            self.restore_mode(self.mode_states.get(i))
        self.pairs.setCurrentIndex(i)
        if hasattr(self,'refresh_timer'):self.inputs_changed()
        if hasattr(self,'preview_timer'):self.preview_timer.start()
        if hasattr(self,'pair_summary'):self.pair_summary.setVisible(bool(i))
        if hasattr(self,'export_stack'):self.export_stack.setCurrentIndex(i);self.refresh_export()
    def capture_mode(self):
        return dict(folder=self.output.text(),historical=self.historical,snapshot=self.run_snapshot,records=self.log_records,summary=self.summary.text(),pairs=[x.text() for x in self.pair_labels],phase=self.phase.text(),step=self.step.text(),percent=self.percent.text(),elapsed=self.elapsed.text(),progress=self.progress.value())
    def restore_mode(self,state):
        state=state or {};self.historical=state.get('historical',False);self.run_snapshot=state.get('snapshot');self.log_records=state.get('records',[])
        self.output.setText(state.get('folder',''));self.summary.setText(state.get('summary','Анализ ещё не запущен.'))
        for t,v in zip(self.pair_labels,state.get('pairs',['Ожидает анализа']*2)):t.setText(v)
        self.phase.setText(state.get('phase','Ожидание запуска'));self.step.setText(state.get('step',''));self.percent.setText(state.get('percent','0%'));self.elapsed.setText(state.get('elapsed','Прошло: 00:00:00'));self.progress.setValue(state.get('progress',0));self.render_log()
    def main_snapshot(self):return {k:e.text() for k,e in self.main_fields.items()}
    def analysis_inputs(self):
        settings=self.snapshot();main=self.main_snapshot()
        common=('ghidra','cache','batch_results_base' if self.current_mode else 'single_results_base',*self.checks)
        keys=tuple(k for k in self.fields if (k.startswith(('steamclient.','steamui.')) if self.current_mode else '.' not in k))
        return ({k:settings[k] for k in set(common+keys) if k not in ('batch_results_base' if not self.current_mode else 'single_results_base',)}, {k:v for k,v in main.items() if (k.startswith('single.') != bool(self.current_mode))})
    def inputs_changed(self,*_):
        if not self.is_busy():
            if hasattr(self,'diagnostics_page'):self.diagnostics_page.reset_notes()
            if self.run_snapshot is not None and not self.historical and self.run_snapshot!=self.analysis_inputs():
                if not self.summary.text().startswith('Параметры изменены.'):
                    self.summary.setText('Параметры изменены. Ниже сохранённая сводка предыдущего анализа.\n'+self.summary.text())
            elif self.summary.text().startswith('Параметры изменены.'):
                self.summary.setText(self.summary.text().split('\n',1)[-1])
            self.invalidate_export();self.refresh_timer.start()
    def choose_results(self):
        if self.is_busy():return
        start=self.output.text() or resolve_path(self.snapshot()['batch_results_base' if self.current_mode else 'single_results_base'],app_dir())
        chosen=QFileDialog.getExistingDirectory(self,'Выбрать папку результатов',start)
        if chosen:
            try:self.load_results(chosen)
            except (ValueError,OSError,TypeError) as exc:QMessageBox.warning(self,'Папка результатов',str(exc))
    def cancel_history(self):
        if hasattr(self,'history_read'):
            self.history_read.invalidate();self.history_loading=False
    def load_results(self,folder):
        self.history_loading=True;self.invalidate_export();self.export_hint.setText('Чтение сохранённых результатов…')
        self.history_read.submit(read_history,folder,bool(self.current_mode));self.read_timer.start()
    def apply_history(self,data):
        root,text,pairs,records=data;self.historical=True;self.run_snapshot=None;self.output.setText(str(root));self.phase.setText('Выбраны сохранённые результаты');self.step.clear();self.percent.clear();self.progress.setValue(0);self.elapsed.setText('')
        self.summary.setText(text)
        for t,v in zip(self.pair_labels,pairs):t.setText(v)
        self.log_records=records;self.render_log();self.refresh_export();self.results_page.set_folder(root,bool(self.current_mode));self.diagnostics_page.set_folder(root,bool(self.current_mode))
    def export_snapshot(self):
        settings=self.snapshot();settings.pop('window_geometry',None);settings.pop('window_maximized',None);settings.pop('theme',None)
        return (self.output.text(),bool(self.current_mode),self.historical,settings,self.main_snapshot())
    def invalidate_export(self):
        if not hasattr(self,'export_read'):return
        self.export_read.invalidate();self.export_key=None;self.export_values={};self.export_valid={}
        for check in self.export_checks.values():check.setEnabled(False)
        self.update_export_button()
    def refresh_export(self):
        if not hasattr(self,'export_read') or self.is_busy() or self.history_loading:return
        self.invalidate_export();key=self.export_snapshot();folder,double,historical,settings,main=key;self.open_folder_button.setEnabled(bool(folder and Path(folder).is_dir()))
        if not folder:return
        self.export_hint.setText('Проверка форматов экспорта…')
        self.export_read.submit(read_export,key,settings,main,folder,double,self.base_dir,historical,tuple(self.export_checks));self.read_timer.start()
    def poll_reads(self):
        history=self.history_read.poll()
        if history is not None:
            self.history_loading=False;data,error=history
            if not self.is_busy():
                if error:QMessageBox.warning(self,'Папка результатов',error);self.refresh_export()
                else:self.apply_history(data)
        result=self.export_read.poll()
        if result is not None and not self.is_busy() and not self.history_loading:
            data,error=result
            if error:self.export_hint.setText('Не удалось проверить экспорт: '+error)
            elif data[0]==self.export_snapshot():
                self.export_key,self.export_values,self.export_valid=data
                for k,check in self.export_checks.items():
                    ok,reason=self.export_valid[k];check.setEnabled(ok);check.setToolTip(reason)
                self.update_export_button()
        if not self.history_read.active and not self.export_read.active:self.read_timer.stop()
    def update_export_button(self,*_):
        if not hasattr(self,'export_button'):return
        count=sum(c.isChecked() and self.export_valid.get(k,(False,''))[0] for k,c in self.export_checks.items());self.export_button.setEnabled(bool(count and not self.operation and not self.export_operation))
        reasons=[(s+' / ' if s!='single' else '')+('RVA + SIG' if f=='functions' else 'Интерфейсы')+': '+reason for (s,f),(ok,reason) in self.export_valid.items() if not ok and (s=='single')== (not self.current_mode)]
        self.export_hint.setText(('Выбрано доступных форматов: '+str(count)+('\n'+'\n'.join(reasons) if reasons else '')) if self.output.text() else '')
    def is_busy(self):
        return self.operation is not None or self.export_operation is not None or getattr(getattr(self,'diagnostics_page',None),'operation',None) is not None or bool(getattr(getattr(self,'cache_page',None),'deleting',False))
    def lock_ui(self,busy):
        self.inputs_card.setEnabled(not busy);self.start_button.setEnabled(not busy);self.export_card.setEnabled(not busy)
        # Allow viewing cache deletion status without permitting changes to paths/algorithms.
        for i in range(3):self.settings_tabs.setTabEnabled(i,not busy)
        self.settings_footer.setEnabled(not busy)
        self.settings_wrapper.setEnabled(not busy or self.cache_page.deleting)
        if hasattr(self,'cache_page'):self.cache_page.operation_changed(busy)
        if hasattr(self,'results_page'):self.results_page.update_controls()
        if hasattr(self,'diagnostics_page'):self.diagnostics_page.update_controls()
        if not busy:self.refresh_export()
    def cache_path_changed(self,*_):
        if self._loading_settings:return
        self.cache_page.set_path(self.fields['cache'].absolute());self.cache_page.activate()
    def cache_protected_paths(self):
        folders=[self.output.text(),*(v.get('folder','') for v in self.mode_states.values())]
        if hasattr(self,'results_page') and self.results_page.folder:folders.append(str(self.results_page.folder))
        if hasattr(self,'diagnostics_page') and self.diagnostics_page.folder:folders.append(str(self.diagnostics_page.folder))
        return protected_cache_paths(self.snapshot(),self.main_snapshot(),folders,self.base_dir,SETTINGS)
    def start_export(self):
        if self.is_busy():return
        if self.history_loading or self.export_key!=self.export_snapshot():self.refresh_export();return
        choices=[k for k,c in self.export_checks.items() if c.isChecked() and self.export_valid.get(k,(False,''))[0]]
        try:op=ExportOperation(self.output.text(),self.export_values,choices,self.historical);op.start()
        except Exception as exc:QMessageBox.warning(self,'Экспорт',str(exc));return
        self.export_operation=op;self.export_terminal=None;self.lock_ui(True);self.export_hint.setText('Подготовка экспорта…');self.export_timer.start()
    def poll_export(self):
        op=self.export_operation
        if op is None:return
        for _ in range(50):
            try:kind,data=op.events.get_nowait()
            except Empty:break
            if kind=='confirm':
                self.export_timer.stop()
                yes=False
                try:yes=QMessageBox.question(self,*data)==QMessageBox.StandardButton.Yes
                finally:op.answer(yes);self.export_timer.start()
            elif kind=='log':self.add_log(data,True)
            elif kind=='finished':self.export_terminal=data
        if self.export_terminal is not None and not op.alive():
            outcomes,paths=self.export_terminal;self.export_timer.stop();self.export_operation=None;self.export_terminal=None;self.lock_ui(False);self.refresh_export()
            self.add_log('Экспорт TOML: '+'\n'.join(outcomes)+('\n'+'\n'.join(paths) if paths else ''),True)
            notice=export_completion_notice(outcomes,paths)
            if notice:
                kind,title,msg=notice;(QMessageBox.warning if kind=='warning' else QMessageBox.information)(self,title,msg)
    def set_checks(self,value):
        if self.is_busy():return
        blockers=[QSignalBlocker(c) for c in self.checks.values()]
        for k,c in self.checks.items():c.setChecked(DEFAULTS[k] if value is None else value)
        del blockers;self.settings_changed()
    def refresh_algorithm_preview(self):
        missing,text=preview(self.snapshot(),bool(self.current_mode),self.base_dir);self.algorithm_notice.setText(text)
        for k,c in self.checks.items():
            affected=[slot for slot,issues in missing.items() if k in issues]
            self.algorithm_states[k].setText('Нет предпосылок'+(' ('+', '.join(affected)+')' if self.current_mode else '') if affected else '')
            c.setToolTip(algorithm_tip(k,missing))
    def theme_changed(self,*_):
        if self._loading_settings:return
        self.settings['theme']=normalize_mode(self.theme_select.currentData());self.theme_manager.set_mode(self.settings['theme']);self.schedule_save()
    def settings_changed(self,*_):
        if self._loading_settings:return
        self.inputs_changed();self.preview_timer.start();self.schedule_save()
    def snapshot(self):
        return {**self.settings,**{k:e.text() for k,e in self.fields.items()},**{k:c.isChecked() for k,c in self.checks.items()}}
    def restore_window(self):
        screens=QApplication.screens();primary=QApplication.primaryScreen();screens=sorted(screens,key=lambda s:s!=primary)
        areas=[(r.x(),r.y(),r.x()+r.width(),r.y()+r.height()) for r in (s.availableGeometry() for s in screens)]
        w,h,x,y=restored_rect(self.settings['window_geometry'],areas);self.setMinimumSize(min(720,w),min(480,h));self.setGeometry(x,y,w,h);self._normal=(w,h,x,y)
        self._maximized=bool(self.settings['window_maximized'])
        if self._maximized:self.setWindowState(self.windowState()|Qt.WindowState.WindowMaximized)
    def track_window(self):
        if not getattr(self,'_saving_ready',False) or not self.isVisible() or self.isMinimized():return
        self._maximized=self.isMaximized()
        rect=self.normalGeometry() if self._maximized else self.geometry()
        if rect.isValid():self._normal=(rect.width(),rect.height(),rect.x(),rect.y())
        self.schedule_save()
    def moveEvent(self,event):super().moveEvent(event);self.track_window()
    def resizeEvent(self,event):super().resizeEvent(event);self.track_window()
    def changeEvent(self,event):
        super().changeEvent(event)
        if event.type()==QEvent.Type.WindowStateChange:self.track_window()
    def schedule_save(self):
        if getattr(self,'_saving_ready',False):self.save_timer.start()
    def persisted_snapshot(self):
        v=self.snapshot();v['window_geometry']=format_geometry(self._normal) if self._normal else '';v['window_maximized']=self._maximized
        return {k:v[k] for k in DEFAULTS}
    def save_settings(self,explicit=False):
        self.save_timer.stop();values=self.persisted_snapshot()
        if not explicit and values==self._saved and SETTINGS.is_file():return True
        try:
            save_preferences(SETTINGS,values);self.settings=values;self._saved=dict(values);self.set_settings_status('Настройки сохранены автоматически:\n'+str(SETTINGS));return True
        except OSError as exc:
            msg='Не удалось сохранить настройки: '+str(exc);self.set_settings_status(msg)
            if explicit:QMessageBox.warning(self,'Настройки',msg)
            return False
    def apply_settings(self,values):
        self._loading_settings=True
        try:
            self.settings=dict(values);self.settings['theme']=normalize_mode(values.get('theme'))
            self.theme_select.setCurrentIndex(MODES.index(self.settings['theme']));self.theme_manager.set_mode(self.settings['theme'])
            for k,e in self.fields.items():e.setText(values[k])
            for k,c in self.checks.items():c.setChecked(values[k])
        finally:self._loading_settings=False
        self.recent_dirs.clear();self.cache_path_changed();self.settings_changed();self.save_settings(explicit=True)
    def reset_settings(self):
        if self.is_busy():return
        msg='Восстановить стандартные настройки, включая пути и алгоритмы? Размер и положение окна сохранятся.\n\nКэш, результаты и исходные файлы не удаляются.\nФайл настроек: '+str(SETTINGS.resolve())+('\nСуществующий файл будет обновлён.' if SETTINGS.exists() else '')
        if QMessageBox.question(self,'Сброс настроек',msg,QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes:return
        self.apply_settings(reset_values(self.persisted_snapshot()))
    def load_old(self):
        if self.is_busy():return
        path,_=QFileDialog.getOpenFileName(self,'Импорт настроек старой версии','','JSON (*.json)')
        if not path:return
        try:
            values=import_settings(path)
            if QMessageBox.question(self,'Импорт','Заменить текущие настройки Qt? Исходный settings.json не изменится.')!=QMessageBox.StandardButton.Yes:return
            self.restore_import_geometry(values);self.apply_settings(values)
        except (OSError,ValueError) as exc:QMessageBox.warning(self,'Импорт',str(exc))
    def restore_import_geometry(self,values):
        # Import paths and options immediately, but preserve current visible window placement.
        # Imported legacy placement is used when loading an existing settings file on startup.
        current=self.persisted_snapshot();values.update(window_geometry=current['window_geometry'],window_maximized=current['window_maximized'])
    def open_folder(self):
        if not self.output.text() or not Path(self.output.text()).is_dir():QMessageBox.warning(self,'Папка результатов','Папка не найдена');return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(self.output.text())):QMessageBox.warning(self,'Папка результатов','Не удалось открыть папку')
    def start_analysis(self):
        if self.is_busy():return
        try:
            request,required,warnings=prepare_request(self.snapshot(),{k:e.text() for k,e in self.main_fields.items()},self.pairs.currentIndex()==1)
            if required:QMessageBox.warning(self,'Проверь входные данные','\n'.join(required));return
            disabled=[NAMES[k] for k in OPTIONS if DEFAULTS[k] and not self.checks[k].isChecked()]
            if disabled:warnings.append('Отключены проверки: '+', '.join(disabled))
            if warnings and QMessageBox.question(self,'Предупреждение','\n'.join(warnings)+'\n\nЧасть проверок может быть пропущена, надёжность результатов может снизиться. Продолжить?',QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes:return
            op=AnalysisOperation(request);op.start()
        except Exception as exc:QMessageBox.critical(self,'Ошибка запуска',str(exc));return
        self.cancel_history();self.invalidate_export();self.operation=op;self.historical=False;self.run_snapshot=self.analysis_inputs();self.terminal=None;self.started=time.monotonic();self.log_records=[];self.log.clear();self.output.clear();self.open_folder_button.setEnabled(False)
        self.lock_ui(True);self.stop_button.setEnabled(True)
        self.progress.setValue(0);self.percent.setText('0%');self.phase.setText('Подготовка анализа');self.step.setText('Вычисление SHA-256 и создание новой папки');self.summary.setText('Анализ выполняется…')
        for t in self.pair_labels:t.setText('Ожидает анализа')
        self.timer.start()
    def stop_analysis(self):
        if self.operation:self.operation.cancel();self.stop_button.setEnabled(False);self.phase.setText('Остановка…');self.step.setText('Ожидание безопасной точки остановки');self.add_log('Запрошена остановка анализа',True)
    def render_log(self,*_):
        self.log.setPlainText('\n'.join(line for line,flag in self.log_records if flag or self.full_log));self.log.jump(True)
    def add_log(self,message,flag=False):
        line=datetime.now().strftime('[%H:%M:%S] ')+display_log(message);self.log_records.append((line,flag));
        if flag or self.full_log:self.log.append_lines([line])
    def toggle_log_mode(self):
        self.full_log=not self.full_log;self.logmode.setText('Подробный журнал' if self.full_log else 'Обычный журнал');self.render_log()
    def open_log_search(self):
        self.log_group.header.setChecked(True);self.log_search_panel.show();self.log_search.setFocus();self.log_search.selectAll()
    def close_log_search(self):self.log_search_panel.hide();self.log.setFocus()
    def find_log(self,back=False):
        q=self.log_search.text();self.log_search_status.setText('Введите текст' if not q else 'Найдено' if self.log.find_text(q,back) else 'Не найдено')
    def poll(self):
        op=self.operation
        if op is None:return
        lines=[];latest=None
        # Bounded batches avoid monopolizing the event loop during a burst of logs.
        for _ in range(250):
            try:kind,payload=op.events.get_nowait()
            except Empty:break
            if kind in ('log','phase_log'):
                line=display_log(payload);flag=kind=='phase_log' or important(payload)
                self.log_records.append((line,flag))
                if flag or self.full_log:lines.append(line)
            elif kind=='progress':latest=payload
            elif kind=='folder':
                self.output.setText(payload);self.results_page.set_folder(payload,bool(self.current_mode),allocated=True);self.diagnostics_page.set_folder(payload,bool(self.current_mode),allocated=True)
            elif kind=='pair':
                slot,status,item,completed=payload;self.pair_labels[('steamclient','steamui').index(slot)].setText(STATUS.get(status,status)+('\n'+item.get('description','') if item else ''))
            elif kind=='finished':self.terminal=payload
        if lines:self.log.append_lines(lines)
        if latest and not op.control.event.is_set():
            done,total,slot,phase,detail=latest
            message,ratio=detail if isinstance(detail,tuple) else (detail,None)
            progress=done/max(1,total);self.progress.setValue(round(progress*1000));self.percent.setText(f'{done*100//max(1,total)}%')
            pair_index=min(op.control.pairs,done//len(PHASES)+1)
            if phase=='Пара обработана':pair_index=max(1,done//len(PHASES))
            pair_label=f'{slot} — пара {pair_index}/{op.control.pairs} · ' if op.control.pairs>1 else ''
            phase_label=f'Фаза {PHASES.index(phase)+1}/{len(PHASES)}: ' if phase in PHASES else ''
            self.phase.setText(pair_label+phase_label+display_stage(phase));self.step.setText(display_log(str(message)+(f' ({ratio*100:.1f}%)' if ratio is not None else '')) if message else 'Обработка пары завершена.' if phase=='Пара обработана' else '')
        secs=int(time.monotonic()-self.started);elapsed=f'Прошло: {secs//3600:02}:{secs//60%60:02}:{secs%60:02}'
        if self.elapsed.text()!=elapsed:self.elapsed.setText(elapsed)
        if self.terminal is not None and not op.alive() and not self._close_question:self.finish_analysis(self.terminal)
    def finish_analysis(self,result):
        self.timer.stop();self.operation=None;self.terminal=None;self.lock_ui(False);self.stop_button.setEnabled(False)
        status=result['status'];folder=result['folder'];title={'OK':'Анализ завершён','PARTIAL':'Анализ частично завершён','FAILED':'Ошибка анализа','CANCELLED':'Анализ остановлен'}[status]
        self.phase.setText(title);self.step.setText('');self.output.setText(folder);self.open_folder_button.setEnabled(bool(folder and Path(folder).is_dir()))
        if status=='OK':self.progress.setValue(1000);self.percent.setText('100%')
        data=result['summary'];bad=[display_stage(k) for k,v in ((data.get('pipeline') or {}).get('stages') or {}).items() if v.get('status') in ('FAILED','BLOCKED')];self.summary.setText(title+('\n'+summary_text(data) if data and 'pairs' not in data else '')+('\nТребуют внимания: '+', '.join(bad) if bad else '')+('\n'+result['error'] if result['error'] else ''))
        if folder and self.current_mode and result.get('summary_view'):
            text,pairs=result['summary_view'];self.summary.setText(title+'\n'+text)
            for t,v in zip(self.pair_labels,pairs):t.setText(v)
        self.refresh_export()
        if folder:
            self.results_page.set_folder(folder,bool(self.current_mode),allocated=True);self.diagnostics_page.set_folder(folder,bool(self.current_mode),allocated=True)
        msg=title+('. Результаты могут быть неполными.' if status in ('PARTIAL','CANCELLED') else '.')+ ('\n\n'+result['error'] if result['error'] else '')+ ('\n\nПапка результатов:\n'+folder if folder else '')
        if self.close_pending:self.close_pending=False;self.close();return
        (QMessageBox.information if status=='OK' else QMessageBox.critical if status=='FAILED' else QMessageBox.warning)(self,title,msg)
    def ask_stop_close(self,title,message):
        if self._close_question:return False
        self._close_question=True
        try:return QMessageBox.question(self,title,message)==QMessageBox.StandardButton.Yes
        finally:self._close_question=False

    def closeEvent(self,event):
        if self._close_question or self._manual_active:
            event.ignore();return
        if self.diagnostics_page.operation is not None:
            event.ignore()
            if not self.diagnostics_page.close_pending and self.ask_stop_close('Диагностика выполняется','Остановить диагностику и закрыть приложение после безопасного завершения?'):
                if self.diagnostics_page.operation is not None:
                    self.diagnostics_page.close_pending=True
                    if self.diagnostics_page.operation.alive():self.diagnostics_page.stop()
                else:QTimer.singleShot(0,self.close)
            return
        if self.cache_page.deleting:
            event.ignore();QMessageBox.information(self,'Удаление кэша','Дождись завершения удаления кэша.');return
        if self.export_operation is not None:
            event.ignore();QMessageBox.information(self,'Экспорт выполняется','Дождись завершения экспорта.');return
        if self.operation is not None:
            event.ignore()
            if not self.close_pending and self.ask_stop_close('Анализ выполняется','Остановить анализ и закрыть приложение после безопасного завершения?'):
                if self.operation is not None:
                    self.close_pending=True
                    if self.operation.alive():self.stop_analysis()
                else:QTimer.singleShot(0,self.close)
            return
        self.track_window()
        if not self.save_settings() and QMessageBox.question(self,'Настройки не сохранены','Не удалось сохранить настройки. Закрыть без сохранения?',QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes:
            event.ignore();return
        self.cancel_history();self.export_read.invalidate();self.read_timer.stop();self.results_page.loader.shutdown()
        event.accept()

def main():
    prepare_windows_identity()
    app=QApplication(sys.argv);app.setStyle('Fusion');configure_application(app);install_translations(app)
    if sys.platform=='win32':app.setFont(QFont('Segoe UI',10))
    # MainWindow applies the saved theme before constructing its pages.
    win=MainWindow();win.show()
    if sys.platform=='win32':
        warning=installation_path_warning(win.base_dir)
        if warning:
            QMessageBox.warning(win,'Путь к приложению',warning)
    return app.exec()

if __name__=='__main__':sys.exit(main())
