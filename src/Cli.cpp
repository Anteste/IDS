#include "Cli.h"

#include <iostream>
#include <stdexcept>

namespace
{
std::string requireValue(int& index, int argc, char** argv, const std::string& optionName)
{
    if (index + 1 >= argc)
    {
        throw std::runtime_error(optionName + " requires a value");
    }
    return argv[++index];
}
}

void printHelp()
{
    std::cout << "Usage: ./netsentinel [--simulate] [--config PATH]\n"
              << "\n"
              << "Main options:\n"
              << "  --simulate        Run safe demo traffic instead of live capture\n"
              << "  --config PATH     Load a configuration file\n"
              << "  --interface IFACE Analyze live packets on a specific interface\n"
              << "  --count N         Stop live capture after N packets\n"
              << "  --help            Show this help text\n";
}

CliOptions parseArgs(int argc, char** argv)
{
    CliOptions options;

    for (int i = 1; i < argc; ++i)
    {
        const std::string arg = argv[i];

        if (arg == "--simulate")
        {
            options.simulate = true;
        }
        else if (arg == "--interface")
        {
            options.interfaceName = requireValue(i, argc, argv, "--interface");
        }
        else if (arg == "--count")
        {
            options.packetCount = std::stoi(requireValue(i, argc, argv, "--count"));
            if (options.packetCount <= 0)
            {
                throw std::runtime_error("--count must be greater than zero");
            }
        }
        else if (arg == "--show-alerts")
        {
            options.showAlerts = true;
        }
        else if (arg == "--type")
        {
            auto type = alertTypeFromString(requireValue(i, argc, argv, "--type"));
            if (!type)
            {
                throw std::runtime_error("Invalid alert type");
            }
            options.alertTypeFilter = *type;
        }
        else if (arg == "--severity")
        {
            auto severity = severityFromString(requireValue(i, argc, argv, "--severity"));
            if (!severity)
            {
                throw std::runtime_error("Invalid severity");
            }
            options.severityFilter = *severity;
        }
        else if (arg == "--source")
        {
            options.sourceFilter = requireValue(i, argc, argv, "--source");
        }
        else if (arg == "--tail-alerts")
        {
            options.tailAlerts = std::stoi(requireValue(i, argc, argv, "--tail-alerts"));
            if (options.tailAlerts <= 0)
            {
                throw std::runtime_error("--tail-alerts must be greater than zero");
            }
            options.showAlerts = true;
        }
        else if (arg == "--config")
        {
            options.configPath = requireValue(i, argc, argv, "--config");
        }
        else if (arg == "--help" || arg == "-h")
        {
            options.help = true;
        }
        else
        {
            throw std::runtime_error("Unknown option: " + arg);
        }
    }

    return options;
}

std::vector<Alert> applyAlertFilters(const std::vector<Alert>& alerts, const CliOptions& options)
{
    std::vector<Alert> filtered;

    for (const auto& alert : alerts)
    {
        if (options.alertTypeFilter && alert.type != *options.alertTypeFilter)
        {
            continue;
        }
        if (options.severityFilter && alert.severity != *options.severityFilter)
        {
            continue;
        }
        if (!options.sourceFilter.empty() && alert.sourceIp != options.sourceFilter)
        {
            continue;
        }
        filtered.push_back(alert);
    }

    if (options.tailAlerts > 0 && static_cast<int>(filtered.size()) > options.tailAlerts)
    {
        filtered.erase(filtered.begin(), filtered.end() - options.tailAlerts);
    }

    return filtered;
}
