#pragma once

#include "core/reports.h"

#include <QWidget>
#include <functional>

class QBoxLayout;
class QCheckBox;
class QComboBox;
class QDateEdit;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

class ReportView final : public QWidget
{
public:
    explicit ReportView(ReportKind kind);
    void load(int sortColumn = -1);
    void display(const ReportPage &result, int page, const ReportQuery &filter);
    void reload();
    void compact(bool enabled);

    std::function<void(ReportQuery, int)> request;
    std::function<void(ReportQuery, ReportFormat, QString)> save;
    std::function<void(QString, bool, bool)> manage;

private:
    void chooseFile();
    void updateSelection();
    void manageSelection(bool remove);

    QBoxLayout *tools_;
    ReportQuery filter_;
    int page_ = 0;
    QTableWidget *table_;
    QComboBox *format_;
    QPushButton *saveButton_;
    QPushButton *back_;
    QPushButton *next_;
    QPushButton *toggle_ = nullptr;
    QPushButton *remove_ = nullptr;
    QLabel *pageLabel_;
    QLineEdit *search_ = nullptr;
    QComboBox *role_ = nullptr;
    QComboBox *state_ = nullptr;
    QComboBox *event_ = nullptr;
    QCheckBox *period_ = nullptr;
    QDateEdit *from_ = nullptr;
    QDateEdit *through_ = nullptr;
};
