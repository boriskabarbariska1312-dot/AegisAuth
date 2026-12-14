#include "ui/report_view.h"
#include "ui/widgets.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateEdit>
#include <QFileDialog>
#include <QHeaderView>
#include <QLineEdit>
#include <QMessageBox>
#include <QStandardPaths>
#include <QShortcut>
#include <QTableWidget>
#include <QVBoxLayout>

#include <algorithm>

namespace {
QComboBox *combo(const QString &name, const QString &caption, const QStringList &items)
{
    auto *box = new QComboBox;
    box->setObjectName(name);
    box->setAccessibleName(caption);
    box->addItems(items);
    box->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    return box;
}

QDateEdit *dateEdit(const QString &name, const QString &caption, const QDate &date)
{
    auto *edit = new QDateEdit(date);
    edit->setObjectName(name);
    edit->setAccessibleName(caption);
    edit->setDisplayFormat("dd.MM.yyyy");
    edit->setCalendarPopup(true);
    edit->setEnabled(false);
    return edit;
}
}

ReportView::ReportView(ReportKind kind)
{
    filter_.kind = kind;
    filter_.descending = kind != ReportKind::Users;
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(14);
    tools_ = new QBoxLayout(QBoxLayout::TopToBottom);
    layout->addLayout(tools_);
    auto *tools = new QHBoxLayout;
    tools_->addLayout(tools, 1);
    if (kind != ReportKind::History) {
        search_ = new QLineEdit;
        search_->setObjectName("search");
        search_->setPlaceholderText(kind == ReportKind::Audit ? "Поиск по журналу" : "Поиск по логину");
        search_->setAccessibleName(search_->placeholderText());
        search_->setMaxLength(128);
        search_->setMinimumWidth(180);
        search_->setClearButtonEnabled(true);
        tools->addWidget(search_, 1);
        connect(search_, &QLineEdit::returnPressed, this, [this] { load(); });
        if (kind == ReportKind::Users) {
            role_ = combo("roleFilter", "Роль", {"Все роли", "Пользователь", "Администратор"});
            state_ = combo("stateFilter", "Состояние", {"Все состояния", "Активен", "Отключён", "Заблокирован"});
            tools->addWidget(role_);
            tools->addWidget(state_);
        } else {
            event_ = combo("eventFilter", "Тип события", {"Все события"});
            const auto &names = Reports::eventNames();
            for (auto it = names.cbegin(); it != names.cend(); ++it) {
                event_->addItem(it.value(), it.key());
            }
            tools->addWidget(event_);
            auto *range = new QHBoxLayout;
            period_ = new QCheckBox("За период");
            period_->setObjectName("period");
            from_ = dateEdit("from", "Начало периода", QDate::currentDate().addDays(-6));
            through_ = dateEdit("through", "Конец периода", QDate::currentDate());
            connect(period_, &QCheckBox::toggled, from_, &QWidget::setEnabled);
            connect(period_, &QCheckBox::toggled, through_, &QWidget::setEnabled);
            range->addWidget(period_);
            range->addWidget(from_);
            range->addWidget(Ui::label("по", "muted"));
            range->addWidget(through_);
            range->addStretch();
            layout->addLayout(range);
        }
        auto *actions = new QHBoxLayout;
        tools_->addLayout(actions);
        actions->addStretch();
        auto *apply = Ui::button("Применить", "apply", "primary");
        actions->addWidget(apply);
        connect(apply, &QPushButton::clicked, this, [this] { load(); });
        auto *reset = Ui::button("Сбросить", "reset");
        actions->addWidget(reset);
        connect(reset, &QPushButton::clicked, this, [this] {
            search_->clear();
            for (auto *box : {role_, state_, event_}) {
                if (box) {
                    box->setCurrentIndex(0);
                }
            }
            if (period_) {
                period_->setChecked(false);
            }
            load();
        });
    } else {
        tools->addWidget(Ui::label("Входы в вашу учётную запись", "muted"));
        tools->addStretch();
    }

    table_ = new QTableWidget;
    table_->setObjectName("reportTable");
    table_->setAccessibleName(kind == ReportKind::History ? "История входов" :
                              kind == ReportKind::Users ? "Пользователи" : "Журнал безопасности");
    const auto headers = Reports::columns(kind);
    table_->setColumnCount(headers.size());
    table_->setHorizontalHeaderLabels(headers);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setTabKeyNavigation(false);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    table_->setMinimumHeight(240);
    table_->setShowGrid(false);
    table_->setAlternatingRowColors(true);
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setMinimumSectionSize(kind == ReportKind::Audit ? 60 : 44);
    table_->verticalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    auto *header = table_->horizontalHeader();
    header->setSectionsClickable(true);
    header->setStretchLastSection(true);
    header->setMinimumSectionSize(110);
    header->setSortIndicatorShown(true);
    connect(header, &QHeaderView::sectionClicked, this, [this](int column) {
        load(column);
    });
    for (int column = 0; column < headers.size(); ++column) {
        const QKeySequence key(QString("Ctrl+%1").arg(column + 1));
        auto *shortcut = new QShortcut(key, this);
        connect(shortcut, &QShortcut::activated, this, [this, column] { load(column); });
        table_->horizontalHeaderItem(column)->setToolTip("Сортировать · " + key.toString());
    }
    layout->addWidget(table_, 1);

    auto *footer = new QHBoxLayout;
    if (kind == ReportKind::Users) {
        toggle_ = Ui::button("Отключить", "toggleUser");
        remove_ = Ui::button("Удалить", "deleteUser", "danger");
        footer->addWidget(toggle_);
        footer->addWidget(remove_);
        connect(toggle_, &QPushButton::clicked, this, [this] { manageSelection(false); });
        connect(remove_, &QPushButton::clicked, this, [this] { manageSelection(true); });
        connect(table_, &QTableWidget::itemSelectionChanged, this, &ReportView::updateSelection);
        updateSelection();
    }
    footer->addStretch();
    back_ = Ui::button("Назад", "prevPage");
    next_ = Ui::button("Далее", "nextPage");
    pageLabel_ = Ui::label("", "muted");
    pageLabel_->setObjectName("pageNumber");
    footer->addWidget(back_);
    footer->addWidget(pageLabel_);
    footer->addWidget(next_);
    connect(back_, &QPushButton::clicked, this, [this] { request(filter_, page_ - 1); });
    connect(next_, &QPushButton::clicked, this, [this] { request(filter_, page_ + 1); });
    layout->addLayout(footer);

    auto *exports = new QHBoxLayout;
    exports->addWidget(Ui::label("Все страницы текущей выборки", "hint"));
    exports->addStretch();
    format_ = combo("format", "Формат отчёта", {"CSV", "JSON"});
    exports->addWidget(format_);
    saveButton_ = Ui::button("Экспорт", "export", "secondary", "download");
    exports->addWidget(saveButton_);
    connect(saveButton_, &QPushButton::clicked, this, &ReportView::chooseFile);
    layout->addLayout(exports);
    saveButton_->setEnabled(false);
    back_->setEnabled(false);
    next_->setEnabled(false);
    auto changed = [this] {
        saveButton_->setEnabled(false);
        back_->setEnabled(false);
        next_->setEnabled(false);
        pageLabel_->setText("Примените фильтры");
    };
    if (search_) {
        connect(search_, &QLineEdit::textChanged, this, changed);
    }
    for (auto *box : {role_, state_, event_}) {
        if (box) {
            connect(box, &QComboBox::currentIndexChanged, this, changed);
        }
    }
    if (period_) {
        connect(period_, &QCheckBox::toggled, this, changed);
        connect(from_, &QDateEdit::dateChanged, this, changed);
        connect(through_, &QDateEdit::dateChanged, this, changed);
    }
}

void ReportView::compact(bool enabled)
{
    tools_->setDirection(enabled ? QBoxLayout::TopToBottom : QBoxLayout::LeftToRight);
}

void ReportView::load(int sortColumn)
{
    ReportQuery query = filter_;
    if (sortColumn >= 0) {
        query.descending = sortColumn == query.sortColumn && !query.descending;
        query.sortColumn = sortColumn;
    }
    if (search_) {
        query.search = search_->text().trimmed();
    }
    if (role_) {
        query.role.reset();
        if (role_->currentIndex() > 0) {
            query.role = role_->currentIndex() == 1 ? Role::User : Role::Admin;
        }
        query.state = static_cast<AccountState>(state_->currentIndex());
    }
    if (event_) {
        query.eventType = event_->currentData().toString();
        query.from.reset();
        query.until.reset();
        if (period_->isChecked()) {
            query.from = from_->date().startOfDay().toSecsSinceEpoch();
            query.until = through_->date().addDays(1).startOfDay().toSecsSinceEpoch();
        }
    }
    saveButton_->setEnabled(false);
    request(query, 0);
}

void ReportView::reload()
{
    if (saveButton_->isEnabled()) {
        request(filter_, page_);
    } else {
        load();
    }
}

void ReportView::display(const ReportPage &result, int page, const ReportQuery &filter)
{
    filter_ = filter;
    if (page > 0 && result.rows.isEmpty()) {
        request(filter_, page - 1);
        return;
    }
    saveButton_->setEnabled(true);
    page_ = page;
    table_->clearSelection();
    table_->setRowCount(0);
    table_->setRowCount(result.rows.size());
    for (int row = 0; row < result.rows.size(); ++row) {
        const auto &data = result.rows[row];
        for (int col = 0; col < data.size(); ++col) {
            auto *item = new QTableWidgetItem(data[col]);
            item->setToolTip(data[col].toHtmlEscaped());
            table_->setItem(row, col, item);
        }
    }
    table_->horizontalHeader()->setSortIndicator(filter_.sortColumn,
        filter_.descending ? Qt::DescendingOrder : Qt::AscendingOrder);
    table_->horizontalHeader()->setStretchLastSection(false);
    table_->resizeColumnsToContents();
    for (int i = 0; i < table_->columnCount(); ++i) {
        int width = table_->columnWidth(i) + 18;
        if (filter_.kind == ReportKind::Audit) {
            // Длинные подписи событий и описания переносятся внутри строки.
            if (i == 1 || i == 4) {
                width = 170;
            } else if (i == 2 || i == 3) {
                width = std::max(width - 30, i == 2 ? 120 : 150);
                for (int row = 0; row < table_->rowCount(); ++row) {
                    const auto value = table_->item(row, i)->text();
                    width = std::max(width, table_->fontMetrics().horizontalAdvance(value) + 30);
                }
            }
        }
        table_->setColumnWidth(i, width);
    }
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->resizeRowsToContents();
    table_->scrollToTop();
    pageLabel_->setText(result.rows.isEmpty() ? "Нет записей" : QString("Страница %1").arg(page + 1));
    back_->setEnabled(page > 0);
    next_->setEnabled(result.hasNext);
    updateSelection();
}

void ReportView::updateSelection()
{
    if (toggle_) {
        const bool selected = table_->currentRow() >= 0 && !table_->selectedItems().isEmpty();
        toggle_->setEnabled(selected);
        remove_->setEnabled(selected);
        const bool disabled = selected && table_->item(table_->currentRow(), 2)->text() == "Отключён";
        toggle_->setText(disabled ? "Включить" : "Отключить");
    }
}

void ReportView::manageSelection(bool remove)
{
    const int row = table_->currentRow();
    if (row < 0 || table_->selectedItems().isEmpty()) {
        return;
    }
    const QString name = table_->item(row, 0)->text();
    if (remove) {
        QMessageBox box(QMessageBox::Question, "Удаление пользователя", "", QMessageBox::NoButton, this);
        box.setTextFormat(Qt::PlainText);
        box.setText(QString("Удалить учётную запись «%1»? Это действие нельзя отменить.").arg(name));
        auto *confirm = box.addButton("Удалить", QMessageBox::DestructiveRole);
        auto *cancel = box.addButton("Отмена", QMessageBox::RejectRole);
        box.setDefaultButton(cancel);
        box.setEscapeButton(cancel);
        box.exec();
        if (box.clickedButton() != confirm) {
            return;
        }
    }
    manage(name, remove, table_->item(row, 2)->text() != "Отключён");
}

void ReportView::chooseFile()
{
    const bool csv = format_->currentIndex() == 0;
    const auto suffix = csv ? "csv" : "json";
    QFileDialog dialog(this, "Сохранение отчёта",
                       QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation));
    dialog.setOption(QFileDialog::DontUseNativeDialog);
    dialog.setAcceptMode(QFileDialog::AcceptSave);
    dialog.setViewMode(QFileDialog::List);
    dialog.resize(850, 500);
    dialog.setLabelText(QFileDialog::Accept, "Сохранить");
    dialog.setLabelText(QFileDialog::Reject, "Отмена");
    dialog.setNameFilter(csv ? "Таблица CSV (*.csv)" : "Документ JSON (*.json)");
    dialog.setDefaultSuffix(suffix);
    const QString title = filter_.kind == ReportKind::Users ? "Пользователи" :
                          filter_.kind == ReportKind::Audit ? "Журнал" : "Входы";
    dialog.selectFile(QString("AegisAuth-%1-%2.%3")
                      .arg(title, QDate::currentDate().toString(Qt::ISODate), suffix));
    if (dialog.exec() == QDialog::Accepted && !dialog.selectedFiles().isEmpty()) {
        const auto file = dialog.selectedFiles().first();
        if (!file.isEmpty()) {
            save(filter_, csv ? ReportFormat::Csv : ReportFormat::Json, file);
        }
    }
}
