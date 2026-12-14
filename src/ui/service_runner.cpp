#include "ui/service_runner.h"

AuthService &ServiceWorker::service()
{
    if (!service_) {
        storage_ = std::make_unique<AppStorage>();
        service_ = std::make_unique<AuthService>(*storage_);
    }
    return *service_;
}

ServiceRunner::ServiceRunner()
    : worker_(new ServiceWorker)
{
    worker_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, worker_, &QObject::deleteLater);
    thread_.start();
}

ServiceRunner::~ServiceRunner()
{
    thread_.quit();
    thread_.wait();
}
