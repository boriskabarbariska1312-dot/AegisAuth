#include "server/api/service.h"
#include "server/sessions/sessions.h"
#include "core/reports.h"
#include "database/server_store.h"

#include <QJsonArray>

namespace Web {
namespace {
struct Table {
    QStringList columns;
    QString select;
    QString filter;
    QVariantList bindings;
};

Table describe(const QString &action, qint64 id, qint64 now)
{
    if (action == "history")
        return {{"at", "result"}, "SELECT id,at,CASE success WHEN 1 THEN 'Успех' ELSE 'Отказ' END AS result "
                                  "FROM login_attempts WHERE user_id=?", "result", {id}};
    if (action == "users")
        return {{"username", "role", "state", "created"},
                "SELECT id,username,role,CASE WHEN disabled THEN 'Отключён' WHEN locked_until>? THEN "
                "'Блокировка' ELSE 'Активен' END AS state,created FROM users", "state", {now}};
    if (action == "audit")
        return {{"at", "event", "actor", "target"}, "SELECT id,at,event,actor,target FROM audit_log",
                "event", {}};
    if (action == "invitations")
        return {{"username", "created", "expires", "state"},
                "SELECT i.rowid AS id,u.username,i.created,i.expires,i.state FROM admin_invitations i "
                "JOIN users u ON u.id=i.user_id", "state", {}};
    throw std::runtime_error("Неизвестный отчёт.");
}
}

Response report(ServerStore &db, const Actor &actor, const Request &r, qint64 now)
{
    auto table = describe(r.action, actor.id, now);
    const auto &fields = r.fields;
    const auto format = fields["format"].toString();
    const auto sort = fields["sort"].toString(table.columns.first());
    const auto order = fields["order"].toString("desc");
    const auto filter = fields["filter"].toString();
    const auto search = fields["q"].toString();
    bool valid = false;
    const int page = fields["page"].toString("1").toInt(&valid);
    const QStringList keys = {"sort", "order", "q", "filter", r.exporting ? "format" : "page"};
    for (auto it = fields.begin(); it != fields.end(); ++it) {
        if (!keys.contains(it.key()) || !it.value().isString() || it.value().toString().size() > 80)
            return error(400, "Неверный параметр.");
    }
    if (!valid || page < 1 || page > 1000000 || !table.columns.contains(sort)
        || (order != "asc" && order != "desc") || (r.exporting && format != "csv" && format != "json"))
        return error(400, "Проверьте сортировку, страницу и формат.");

    // Имена столбцов берём только из описания отчёта. Поиск не интерпретирует шаблоны LIKE.
    auto sql = "SELECT " + table.columns.join(',') + " FROM (" + table.select + ") WHERE 1";
    if (!filter.isEmpty()) {
        sql += " AND " + table.filter + "=?";
        table.bindings << filter;
    }
    // SQLite lower() не учитывает кириллицу. При поиске отбираем совпадения
    // по мере чтения, до счётчика страницы, одинаково для экрана и выгрузки.
    sql += " ORDER BY " + sort + " " + order + ",id DESC";
    int skip = (page - 1) * 25;
    if (search.isEmpty()) {
        sql += " LIMIT ? OFFSET ?";
        table.bindings << (r.exporting ? 10001 : 26) << skip;
        skip = 0;
    }
    auto query = db.run(sql, table.bindings);
    QJsonArray rows;
    bool more = false;
    QByteArray csv;
    if (format == "csv")
        csv = Reports::csvLine(table.columns);
    int count = 0;
    while (db.next(query)) {
        if (!search.isEmpty()) {
            bool match = false;
            for (int i = 0; i < table.columns.size() && !match; ++i)
                match = query.value(i).toString().contains(search, Qt::CaseInsensitive);
            if (!match)
                continue;
            if (skip > 0) {
                --skip;
                continue;
            }
        }
        if (++count > (r.exporting ? 10000 : 25)) {
            more = true;
            break;
        }
        QJsonObject row;
        QStringList values;
        for (int i = 0; i < table.columns.size(); ++i) {
            const auto value = query.value(i);
            if (format == "csv")
                values << value.toString();
            else
                row.insert(table.columns[i], QJsonValue::fromVariant(value));
        }
        if (format == "csv")
            csv += Reports::csvLine(values);
        else
            rows.append(row);
    }
    query.finish();
    if (!r.exporting)
        return Response({{"rows", rows}, {"more", more}});
    if (more)
        return error(422, "Больше 10 000 строк. Уточните фильтр.");
    if (r.action != "history") {
        const QString name = r.action == "users" ? "пользователей" : "журнала";
        db.audit(now, "Экспорт " + name + " (" + format.toUpper() + ")", actor.username);
    }
    Response result;
    result.body = format == "csv" ? csv : QJsonDocument(rows).toJson(QJsonDocument::Compact);
    result.download = r.action.toLatin1() + "." + format.toLatin1();
    return result;
}
}
