#pragma once

#include <QFrame>
#include <QLabel>
#include <QPushButton>

namespace Ui {
QLabel *label(const QString &text, const QString &style, bool wrap = false);
QPushButton *button(const QString &text, const QString &name, const QString &style = "secondary",
                    const QString &icon = {});
QFrame *panel(const QString &name = "card");
QWidget *brand();
void style(QWidget *widget, const QString &value);
}
