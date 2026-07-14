#ifndef IDS_CLI_H
#define IDS_CLI_H

#include "Alert.h"

#include <optional>
#include <string>
#include <vector>

struct CliOptions
{
    std::string configPath{"config/ids.conf"};
    bool simulate{false};
    std::string interfaceName;
    int packetCount{0};
    bool showAlerts{false};
    int tailAlerts{0};
    std::optional<AlertType> alertTypeFilter;
    std::optional<Severity> severityFilter;
    std::string sourceFilter;
    bool help{false};
};

CliOptions parseArgs(int argc, char** argv);
void printHelp();
std::vector<Alert> applyAlertFilters(const std::vector<Alert>& alerts, const CliOptions& options);

#endif
