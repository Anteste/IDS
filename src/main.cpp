#include "AlertManager.h"
#include "Cli.h"
#include "DetectionEngine.h"
#include "EventSimulator.h"
#include "FileLogger.h"
#include "IdsConfig.h"
#include "LiveCapture.h"
#include "PortScanRule.h"
#include "SecurityAnalyzer.h"
#include "SshBruteForceRule.h"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
void printBanner(bool useColor)
{
    const char* banner = R"(░███    ░██               ░██                                        ░██    ░██                      ░██
░████   ░██               ░██                                        ░██                             ░██
░██░██  ░██  ░███████  ░████████  ░███████   ░███████  ░████████  ░████████ ░██░████████   ░███████  ░██
░██ ░██ ░██ ░██    ░██    ░██    ░██        ░██    ░██ ░██    ░██    ░██    ░██░██    ░██ ░██    ░██ ░██
░██  ░██░██ ░█████████    ░██     ░███████  ░█████████ ░██    ░██    ░██    ░██░██    ░██ ░█████████ ░██
░██   ░████ ░██           ░██           ░██ ░██        ░██    ░██    ░██    ░██░██    ░██ ░██        ░██
░██    ░███  ░███████      ░████  ░███████   ░███████  ░██    ░██     ░████ ░██░██    ░██  ░███████  ░██
)";

    if (useColor)
    {
        std::cout << "\033[1;36m" << banner << "\033[0m" << std::endl;
    }
    else
    {
        std::cout << banner << std::endl;
    }
}

void printStoredAlerts(const FileLogger& logger, const CliOptions& options, bool useColor)
{
    const auto alerts = applyAlertFilters(logger.loadAlerts(), options);
    if (alerts.empty())
    {
        std::cout << "[INFO] No stored alerts matched the selected filters" << std::endl;
        return;
    }

    for (const auto& alert : alerts)
    {
        std::cout << alert.toTerminalString(useColor) << std::endl;
    }
}

void processEvent(const NetworkEvent& event, DetectionEngine& engine, SecurityAnalyzer& securityAnalyzer,
    AlertManager& alertManager, const FileLogger& logger, bool useColor)
{
    std::cout << event.toTerminalString(useColor) << std::endl;
    logger.logEvent(event);
    securityAnalyzer.observeEvent(event);

    const auto alerts = engine.processEvent(event);
    for (const auto& alert : alerts)
    {
        securityAnalyzer.observeAlert(alert);
        alertManager.addAlert(alert);
        logger.logAlert(alert);
        alertManager.printAlert(alert);
    }
}
}

int main(int argc, char** argv)
{
    try
    {
        const CliOptions options = parseArgs(argc, argv);
        if (options.help)
        {
            printHelp();
            return 0;
        }

        ConfigLoader::writeDefaultIfMissing(options.configPath);
        const IdsConfig config = ConfigLoader::load(options.configPath);

        DetectionEngine engine;
        engine.addRule(std::make_unique<PortScanRule>(config));
        engine.addRule(std::make_unique<SshBruteForceRule>(config));
        SecurityAnalyzer securityAnalyzer;

        const bool useColor = config.ansiColorEnabled;
        AlertManager alertManager(useColor);
        FileLogger logger(config.eventLogPath, config.alertLogPath);

        if (options.showAlerts)
        {
            printStoredAlerts(logger, options, useColor);
            return 0;
        }

        printBanner(useColor);
        std::cout << (useColor ? "\033[1;36m[INFO]\033[0m " : "[INFO] ") << "NetSentinel started" << std::endl;
        std::cout << (useColor ? "\033[36m[INFO]\033[0m " : "[INFO] ") << "Config: " << options.configPath << std::endl;
        std::cout << (useColor ? "\033[36m[INFO]\033[0m " : "[INFO] ") << "Event log: " << logger.getEventLogPath() << std::endl;
        std::cout << (useColor ? "\033[36m[INFO]\033[0m " : "[INFO] ") << "Alert log: " << logger.getAlertLogPath() << std::endl;

        if (options.simulate)
        {
            std::cout << (useColor ? "\033[36m[INFO]\033[0m " : "[INFO] ") << "Running defensive simulation mode" << std::endl;
            EventSimulator simulator(config);
            const auto events = simulator.generateEvents();

            for (const auto& event : events)
            {
                processEvent(event, engine, securityAnalyzer, alertManager, logger, useColor);
            }

            alertManager.printStatus(engine.processedEventCount());
            securityAnalyzer.printSummary(useColor);
            return 0;
        }

        const std::string interfaceName = options.interfaceName.empty()
            ? config.liveCaptureInterface
            : options.interfaceName;
        const int packetCount = options.packetCount > 0
            ? options.packetCount
            : config.liveCapturePacketCount;

        LiveCapture capture(interfaceName);
        std::cout << (useColor ? "\033[36m[INFO]\033[0m " : "[INFO] ")
                  << "Analyzing live packets on interface " << capture.getInterfaceName()
                  << " for " << packetCount << " packets" << std::endl;
        std::cout << (useColor ? "\033[33m[INFO]\033[0m " : "[INFO] ")
                  << "Live capture may require administrator permissions" << std::endl;

        capture.capture(packetCount, [&](const NetworkEvent& event)
        {
            processEvent(event, engine, securityAnalyzer, alertManager, logger, useColor);
        });

        alertManager.printStatus(engine.processedEventCount());
        securityAnalyzer.printSummary(useColor);
        return 0;
    }
    catch (const std::exception& ex)
    {
        std::cerr << "[ERROR] " << ex.what() << std::endl;
        return 1;
    }
}
