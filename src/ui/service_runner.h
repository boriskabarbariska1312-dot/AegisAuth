#pragma once

#include "core/app_storage.h"
#include "core/auth_service.h"

#include <QThread>

#include <memory>

class ServiceWorker final : public QObject
{
public:
    AuthService &service();

private:
    std::unique_ptr<AppStorage> storage_;
    std::unique_ptr<AuthService> service_;
};

class ServiceRunner final : public QObject
{
public:
    ServiceRunner();
    ~ServiceRunner() override;

    // Работа захватывает только данные. Обработчики результата вызываются в потоке окна.
    template<class Work, class Done, class Failed>
    void submit(Work work, Done done, Failed failed)
    {
        QMetaObject::invokeMethod(worker_, [this, work, done, failed] {
            try {
                auto value = work(worker_->service());
                QMetaObject::invokeMethod(this, [done, value = std::move(value)] { done(value); },
                                          Qt::QueuedConnection);
            } catch (const SessionExpired &error) {
                QMetaObject::invokeMethod(this, [failed, message = QString::fromUtf8(error.what())] {
                    failed(message, true);
                }, Qt::QueuedConnection);
            } catch (const std::runtime_error &error) {
                QMetaObject::invokeMethod(this, [failed, message = QString::fromUtf8(error.what())] {
                    failed(message, false);
                }, Qt::QueuedConnection);
            } catch (...) {
                QMetaObject::invokeMethod(this, [failed] {
                    failed("Не удалось завершить операцию.", false);
                }, Qt::QueuedConnection);
            }
        }, Qt::QueuedConnection);
    }

private:
    QThread thread_;
    ServiceWorker *worker_;
};
