#include "ui/credentials_form.h"
#include "ui/widgets.h"

#include <QCheckBox>
#include <QLineEdit>
#include <QVBoxLayout>

CredentialsForm::CredentialsForm(FormMode selected)
    : mode(selected)
{
    const bool change = mode == FormMode::Password;
    const bool login = mode == FormMode::Login;
    const bool setup = mode == FormMode::Setup;
    setObjectName(change ? "card" : "credentials");
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(32, 28, 32, 28);
    layout->setSpacing(9);
    if (!change) {
        layout->addStretch();
        layout->addWidget(Ui::label(setup ? "ПЕРВЫЙ ЗАПУСК" : "УЧЁТНАЯ ЗАПИСЬ", "eyebrow"));
        layout->addWidget(Ui::label(setup ? "Первый администратор"
                                        : login ? "Вход в систему" : "Регистрация", "title", true));
        if (setup) {
            layout->addWidget(Ui::label("Создайте учётную запись для управления пользователями.",
                                        "muted", true));
        }
    }
    layout->addSpacing(6);
    QList<QLineEdit *> edits;
    auto field = [&](const QString &caption, const QString &name, bool secret = true) {
        auto *edit = new QLineEdit;
        edit->setObjectName(name);
        edit->setAccessibleName(caption);
        // Дополнительный символ позволяет обнаружить слишком длинный ввод без его принятия.
        edit->setMaxLength(secret ? 257 : 33);
        if (secret) {
            edit->setEchoMode(QLineEdit::Password);
            edit->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText);
        }
        auto *label = Ui::label(caption, "field");
        label->setBuddy(edit);
        layout->addWidget(label);
        layout->addWidget(edit);
        edits.append(edit);
        return edit;
    };
    if (change) {
        previous = field("Текущий пароль", "oldPassword");
    } else {
        username = field("Логин", "username", false);
        if (!login) {
            layout->addWidget(Ui::label("3–32 символа. Латинские буквы, цифры, точка, дефис и подчёркивание.",
                                        "hint", true));
        }
    }
    password = field(change ? "Новый пароль" : "Пароль", "password");
    if (!login) {
        layout->addWidget(Ui::label("15–128 символов. Пробелы и регистр учитываются.", "hint", true));
        confirmation = field("Подтвердите пароль", "confirmation");
    }
    showPassword = new QCheckBox(login ? "Показать пароль" : "Показать пароли");
    showPassword->setObjectName("showPassword");
    layout->addWidget(showPassword);
    connect(showPassword, &QCheckBox::toggled, this, [this](bool visible) {
        for (auto *edit : {previous, password, confirmation}) {
            if (edit) {
                edit->setEchoMode(visible ? QLineEdit::Normal : QLineEdit::Password);
            }
        }
    });
    layout->addSpacing(7);
    submit = Ui::button(change ? "Сохранить пароль" : setup ? "Создать администратора"
                            : login ? "Войти" : "Зарегистрироваться", "submit", "primary");
    layout->addWidget(submit);
    for (int i = 0; i < edits.size(); ++i) {
        auto *edit = edits[i];
        if (i + 1 < edits.size()) {
            auto *next = edits[i + 1];
            connect(edit, &QLineEdit::returnPressed, next, [next] { next->setFocus(); });
            QWidget::setTabOrder(edit, next);
        } else {
            connect(edit, &QLineEdit::returnPressed, submit, &QPushButton::click);
        }
    }
    QWidget::setTabOrder(edits.last(), showPassword);
    QWidget::setTabOrder(showPassword, submit);
    if (!setup && !change) {
        alternate = Ui::button(login ? "Создать учётную запись" : "Вернуться ко входу",
                               "alternate", "link");
        layout->addWidget(alternate);
    }
    if (!change) {
        layout->addStretch();
    }
}

void CredentialsForm::clearSecrets()
{
    showPassword->setChecked(false);
    for (auto *edit : {previous, password, confirmation}) {
        if (edit) {
            edit->setText({});
        }
    }
}

void CredentialsForm::focusFirst()
{
    (username ? username : previous)->setFocus();
}
