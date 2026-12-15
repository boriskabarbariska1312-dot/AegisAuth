#include "database/server_store.h"
#include "server/sessions/sessions.h"

#include <QTemporaryDir>
#include <QTest>

class SessionsTest : public QObject
{
    Q_OBJECT
private slots:
    void sessions()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        QVERIFY(qputenv("XDG_DATA_HOME", temp.path().toUtf8()));
        QVERIFY(qputenv("XDG_CONFIG_HOME", temp.path().toUtf8()));
        QCoreApplication::setApplicationName("AegisAuthServer");
        ServerStore db;
        ServerTransaction tx(db);
        db.run("INSERT INTO users(username,password_hash,created) VALUES(?,?,?)", {"Demo","fixture",0});
        const auto first = Web::issue(db, 1, 0);
        const auto second = Web::issue(db, 1, 0);
        QCOMPARE(first.size(), 64);
        QVERIFY(first != second);
        QVERIFY(Web::authenticate(db, first, 899));
        QVERIFY(!Web::authenticate(db, second, 900));
        Web::purge(db, 900);
        QCOMPARE(db.scalar("SELECT count(*) FROM sessions").toInt(), 1);
        for (int now = 900; now < 28800; now += 600)
            QVERIFY(Web::authenticate(db, first, now));
        QVERIFY(!Web::authenticate(db, first, 28800));
        const auto third = Web::issue(db, 1, 28800);
        db.run("UPDATE users SET session_stamp=session_stamp+1");
        QVERIFY(!Web::authenticate(db, third, 28800));
        db.run("UPDATE users SET disabled=1");
        QCOMPARE(db.scalar("SELECT count(*) FROM sessions").toInt(), 0);
        tx.commit();
    }
};
QTEST_GUILESS_MAIN(SessionsTest)
#include "sessions_test.moc"
