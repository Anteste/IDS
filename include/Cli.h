#ifndef IDS_CLI_H
#define IDS_CLI_H

#include <string>

struct CliOptions
{
    std::string configPath{"config/ids.conf"};
    bool simulate{false};
    std::string interfaceName;
    int packetCount{0};
    bool help{false};
};

CliOptions parseArgs(int argc, char** argv);
void printHelp();

#endif
