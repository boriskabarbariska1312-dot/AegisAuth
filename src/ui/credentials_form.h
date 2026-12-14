#pragma once

#include <QFrame>

class QLineEdit;
class QCheckBox;
class QPushButton;

enum class FormMode { Setup, Login, Register, Password };

class CredentialsForm final : public QFrame
{
public:
    explicit CredentialsForm(FormMode mode);
    void clearSecrets();
    void focusFirst();

    const FormMode mode;
    QLineEdit *username = nullptr;
    QLineEdit *previous = nullptr;
    QLineEdit *password;
    QLineEdit *confirmation = nullptr;
    QCheckBox *showPassword;
    QPushButton *submit;
    QPushButton *alternate = nullptr;
};
