#include "ui/widgets.h"

#include <QHBoxLayout>
#include <QStyle>

QLabel *Ui::label(const QString &text, const QString &style, bool wrap)
{
    auto *result = new QLabel;
    result->setTextFormat(Qt::PlainText);
    result->setText(text);
    result->setProperty("kind", style);
    result->setWordWrap(wrap);
    return result;
}

QPushButton *Ui::button(const QString &text, const QString &name, const QString &style,
                        const QString &icon)
{
    auto *result = new QPushButton(text);
    result->setObjectName(name);
    result->setProperty("kind", style);
    result->setCursor(Qt::PointingHandCursor);
    if (!icon.isEmpty()) {
        result->setIcon(QIcon(":/icons/" + icon + ".svg"));
        result->setIconSize({19, 19});
    }
    return result;
}

QFrame *Ui::panel(const QString &name)
{
    auto *frame = new QFrame;
    frame->setObjectName(name);
    return frame;
}

QWidget *Ui::brand()
{
    auto *box = new QWidget;
    auto *layout = new QHBoxLayout(box);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(11);
    layout->addWidget(label("AA", "badge"));
    layout->addWidget(label("AegisAuth", "brand"));
    layout->addStretch();
    return box;
}

void Ui::style(QWidget *widget, const QString &value)
{
    widget->setProperty("kind", value);
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}
