#include "ui/main_window.h"
#include "test_support.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDateEdit>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QLabel>
#include <QLibraryInfo>
#include <QLocale>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTest>
#include <QTimer>
#include <QTranslator>
#include <QUuid>

using namespace TestSupport;

namespace {
const QString secret = QUuid::createUuid().toString();
const QString replacement = QUuid::createUuid().toString();

template<class T>
T *widget(MainWindow &window, const QString &name)
{
    for (auto *item : window.findChildren<T *>(name)) {
        if (item->isVisible()) {
            return item;
        }
    }
    qCritical() << "Не найден элемент" << name;
    throw std::logic_error("Неверный экран.");
}

void ready(MainWindow &window)
{
    check(QTest::qWaitFor([&] { return !window.busy(); }, 8000));
    QTest::qWait(15);
}

void snapshot(QWidget &window, const QString &name)
{
    const auto dir = qEnvironmentVariable("AA_TEST_SNAPSHOTS");
    if (!dir.isEmpty()) {
        check(window.grab().save(dir + "/" + name + ".png"));
    }
}

void click(MainWindow &window, const QString &name)
{
    auto *button = widget<QPushButton>(window, name);
    check(button->isEnabled());
    QTest::mouseClick(button, Qt::LeftButton);
    ready(window);
}

void fill(MainWindow &window, const QString &username, const QString &password)
{
    widget<QLineEdit>(window, "username")->setText(username);
    widget<QLineEdit>(window, "password")->setText(password);
}

void seed(bool many)
{
    AppStorage storage;
    AuthService service(storage);
    service.setupAdmin("Manager", secret);
    service.registerUser("Reader", secret);
    if (many) {
        QSqlQuery query(connection());
        for (int i = 0; i < 27; ++i) {
            check(query.exec("INSERT INTO audit_log(event_type,description,created_at) "
                             "VALUES ('login_failed','Неверный пароль',strftime('%s','now')-3600)"));
        }
    }
}

void login(MainWindow &window, const QString &name)
{
    fill(window, name, secret);
    click(window, "submit");
}

void setup(MainWindow &window)
{
    snapshot(window, "setup");
    window.resize(680, 480);
    QTest::qWait(50);
    snapshot(window, "setupSmall");
    window.resize(1100, 760);
    QTest::qWait(50);
    fill(window, "Manager", secret);
    widget<QLineEdit>(window, "confirmation")->setText("x");
    click(window, "submit");
    check(widget<QLabel>(window, "message")->text().contains("не совпадают"));
    auto *confirm = widget<QLineEdit>(window, "confirmation");
    confirm->setText(secret);
    widget<QCheckBox>(window, "showPassword")->click();
    check(confirm->echoMode() == QLineEdit::Normal);
    int ticks = 0;
    QTimer timer;
    timer.setInterval(2);
    QObject::connect(&timer, &QTimer::timeout, [&] { ticks += window.busy(); });
    timer.start();
    auto *submit = widget<QPushButton>(window, "submit");
    submit->click();
    check(window.busy() && !submit->isEnabled());
    submit->click();
    ready(window);
    timer.stop();
    check(ticks > 0);
    check(widget<QLineEdit>(window, "password")->text().isEmpty());
    login(window, "Manager");
    check(widget<QLabel>(window, "pageTitle")->text() == "Обзор");
    snapshot(window, "overview");
    click(window, "navProfile");
    check(widget<QLabel>(window, "pageTitle")->text() == "Мой профиль");
}

void signup(MainWindow &window)
{
    snapshot(window, "login");
    auto *name = widget<QLineEdit>(window, "username");
    name->setFocus();
    QTest::keyClick(name, Qt::Key_Tab);
    check(widget<QLineEdit>(window, "password")->hasFocus());
    fill(window, "Nobody", secret);
    click(window, "submit");
    const auto message = widget<QLabel>(window, "message")->text();
    fill(window, "Manager", replacement);
    click(window, "submit");
    check(widget<QLabel>(window, "message")->text() == message);
    click(window, "alternate");
    snapshot(window, "signup");
    fill(window, "New.User", secret);
    widget<QLineEdit>(window, "confirmation")->setText(secret);
    click(window, "submit");
    fill(window, "NEW.USER", secret);
    QTest::keyClick(widget<QLineEdit>(window, "password"), Qt::Key_Return);
    ready(window);
    check(widget<QLabel>(window, "pageTitle")->text() == "Профиль");
    check(!window.findChild<QPushButton *>("navUsers"));
    snapshot(window, "profile");
    click(window, "navHistory");
    snapshot(window, "history");
    check(widget<QTableWidget>(window, "reportTable")->rowCount() == 1);
    click(window, "navPassword");
    snapshot(window, "change");
    widget<QLineEdit>(window, "oldPassword")->setText(secret);
    widget<QLineEdit>(window, "password")->setText(replacement);
    widget<QLineEdit>(window, "confirmation")->setText(replacement);
    click(window, "submit");
    check(widget<QLabel>(window, "message")->text().contains("изменён"));
    click(window, "logout");
    fill(window, "New.User", replacement);
    click(window, "submit");
    check(widget<QLabel>(window, "pageTitle")->text() == "Профиль");
}

void admin(MainWindow &window)
{
    login(window, "Manager");
    click(window, "navUsers");
    auto *table = widget<QTableWidget>(window, "reportTable");
    check(table->rowCount() == 2 && table->item(0, 0)->text() == "Manager");
    snapshot(window, "users");
    window.resize(680, 480);
    QTest::qWait(50);
    check(widget<QPushButton>(window, "reset")->mapTo(&window, QPoint()).x()
          + widget<QPushButton>(window, "reset")->width() <= window.width());
    window.resize(1100, 760);
    QTest::qWait(50);
    auto *header = table->horizontalHeader();
    QTest::mouseClick(header->viewport(), Qt::LeftButton, {}, {25, 10});
    ready(window);
    check(table->item(0, 0)->text() == "Reader");
    widget<QLineEdit>(window, "search")->setText("ead");
    widget<QComboBox>(window, "roleFilter")->setCurrentIndex(1);
    check(!widget<QPushButton>(window, "export")->isEnabled());
    click(window, "apply");
    check(widget<QPushButton>(window, "export")->isEnabled());
    check(table->rowCount() == 1);
    table->setCurrentCell(0, 0);
    click(window, "toggleUser");
    check(table->item(0, 2)->text() == "Отключён");
    table->setCurrentCell(0, 0);
    click(window, "toggleUser");
    check(table->item(0, 2)->text() == "Активен");
    table->setCurrentCell(0, 0);
    for (const bool confirm : {false, true}) {
        QTimer::singleShot(10, [confirm] {
            auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
            if (box) {
                for (auto *button : box->buttons()) {
                    if (button->text() == (confirm ? "Удалить" : "Отмена")) {
                        button->click();
                        break;
                    }
                }
            }
        });
        click(window, "deleteUser");
        check(table->rowCount() == (confirm ? 0 : 1));
    }
    click(window, "navAudit");
    table = widget<QTableWidget>(window, "reportTable");
    window.activateWindow();
    check(QTest::qWaitForWindowActive(&window));
    table->setFocus();
    snapshot(window, "audit");
    QTest::keyClick(window.windowHandle(), Qt::Key_1, Qt::ControlModifier);
    ready(window);
    check(table->item(0, 1)->text() == "Отказ во входе");
    QTest::keyClick(window.windowHandle(), Qt::Key_1, Qt::ControlModifier);
    ready(window);
    check(table->rowCount() == 25);
    click(window, "nextPage");
    check(table->rowCount() > 0 && table->rowCount() < 25);
    click(window, "prevPage");
    check(table->rowCount() == 25);
    widget<QCheckBox>(window, "period")->click();
    auto *events = widget<QComboBox>(window, "eventFilter");
    events->setCurrentIndex(events->findData("user_deleted"));
    click(window, "apply");
    check(table->rowCount() == 1 && table->item(0, 3)->text() == "Reader");
    widget<QDateEdit>(window, "from")->setDate(QDate::currentDate().addDays(1));
    click(window, "apply");
    check(widget<QLabel>(window, "message")->text().contains("диапазон"));
    check(!widget<QPushButton>(window, "export")->isEnabled());
    click(window, "reset");
    window.resize(680, 540);
    QTest::qWait(50);
    snapshot(window, "small");
    click(window, "navUsers");
    snapshot(window, "usersSmall");
}

void revocation(MainWindow &window)
{
    login(window, "Reader");
    AppStorage other;
    AuthService admin(other);
    check(admin.login("Manager", secret));
    admin.setDisabled("Reader", true);
    click(window, "navHistory");
    check(widget<QLabel>(window, "message")->text().contains("Сессия завершена"));
    check(widget<QLineEdit>(window, "username")->text().isEmpty());
}

void fileDialog(MainWindow &window, const QString &path)
{
    login(window, "Reader");
    click(window, "navHistory");
    widget<QComboBox>(window, "format")->setCurrentIndex(1);
    for (const bool accept : {false, true}) {
        QTimer::singleShot(70, [path, accept] {
            auto *dialog = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
            if (dialog) {
                snapshot(*dialog, "saveDialog");
                if (accept) {
                    dialog->setDirectory(QFileInfo(path).absolutePath());
                    dialog->findChild<QLineEdit *>("fileNameEdit")->setText(QFileInfo(path).fileName());
                    QMetaObject::invokeMethod(dialog, "accept");
                } else {
                    dialog->reject();
                }
            }
        });
        click(window, "export");
        check(QFile::exists(path) == accept);
    }
}

void shutdown(MainWindow &window)
{
    login(window, "Reader");
    click(window, "navPassword");
    widget<QLineEdit>(window, "oldPassword")->setText(secret);
    widget<QLineEdit>(window, "password")->setText(replacement);
    widget<QLineEdit>(window, "confirmation")->setText(replacement);
    widget<QPushButton>(window, "submit")->click();
    check(window.busy());
    QTest::qWait(10);
    window.close();
}
}

int main(int argc, char *argv[])
{
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QTemporaryDir dir;
    try {
        check(qputenv("HOME", QFile::encodeName(dir.path())));
        check(qputenv("XDG_CACHE_HOME", QFile::encodeName(dir.filePath("cache"))));
        isolate(dir);
        QApplication app(argc, argv);
        QLocale::setDefault(QLocale(QLocale::Russian));
        QTranslator translations;
        if (translations.load("qtbase_ru", QLibraryInfo::path(QLibraryInfo::TranslationsPath))) {
            app.installTranslator(&translations);
        }
        const auto scenario = app.arguments().value(1);
        if (scenario != "setup") {
            seed(scenario == "admin");
        }
        const auto key = dir.filePath("config/AegisAuth/pepper.key");
        if (scenario == "recovery") {
            check(QFile::rename(key, key + ".bak"));
        }
        {
            MainWindow window;
            window.show();
            ready(window);
            if (scenario == "setup") setup(window);
            else if (scenario == "signup") signup(window);
            else if (scenario == "admin") admin(window);
            else if (scenario == "revocation") revocation(window);
            else if (scenario == "dialog") fileDialog(window, dir.filePath("test.json"));
            else if (scenario == "shutdown") shutdown(window);
            else if (scenario == "recovery") {
                check(!QFile::exists(key));
                check(widget<QLabel>(window, "message")->text().contains("ключ"));
                check(QFile::rename(key + ".bak", key));
                click(window, "retry");
                login(window, "Reader");
                check(widget<QLabel>(window, "pageTitle")->text() == "Профиль");
            } else check(false);
        }
        check(QSqlDatabase::connectionNames().isEmpty());
        return EXIT_SUCCESS;
    } catch (const std::exception &error) {
        qCritical() << error.what();
        return EXIT_FAILURE;
    }
}
