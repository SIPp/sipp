/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 *  Author : Richard GAYRAUD - 04 Nov 2003
 *           Marc LAMBERTON
 *           Olivier JACQUES
 *           Herve PELLAN
 *           David MANSUTTI
 *           Francois-Xavier Kowalski
 *           Gerard Lyonnaz
 *           Francois Draperi (for dynamic_id)
 *           From Hewlett Packard Company.
 *           F. Tarek Rogers
 *           Peter Higginson
 *           Vincent Luba
 *           Shriram Natarajan
 *           Guillaume Teissier from FTR&D
 *           Clement Chen
 *           Wolfgang Beck
 *           Charles P Wright from IBM Research
 *           Martin Van Leeuwen
 *           Andy Aicken
 *           Michael Hirschbichler
 */

#include <dlfcn.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <iostream>
#include <sstream>
#include <string>
#include <chrono>
#include <thread>
#include <vector>

#ifdef __APPLE__
/* Provide OSX version of extern char **environ; */
#include <crt_externs.h>
#define environ (*_NSGetEnviron())
#endif
extern char** environ;

#define GLOBALS_FULL_DEFINITION
#include "sipp.hpp"

#include "sip_parser.hpp"
#include "socket.hpp"
#include "logger.hpp"
#include "luascript.hpp"
#include "assert.h"
#include "config.h"
#include "version.h"

extern SIPpSocket *ctrl_socket;
extern SIPpSocket *stdin_socket;
static bool random_base_ssrc = false;

/* These could be local to main, but for the option processing table. */
static int argiFileName;
static int argiLuaFile;
static std::atomic<bool> run_echo_thread(true);
static void grow_rtp_echo();

/***************** Option Handling Table *****************/
struct sipp_option {
    const char *option;
    const char *help;
    int type;
    void *data;
    /* Pass -1: The error log and its time format, for an error in any option. */
    /* Pass 0: Help and other options that should exit immediately. */
    /* Pass 1: All other options. */
    /* Pass 2: Scenario parsing. */
    int pass;
};

#define SIPP_OPTION_HELP           1
#define SIPP_OPTION_INT            2
#define SIPP_OPTION_SETFLAG        3
#define SIPP_OPTION_UNSETFLAG      4
#define SIPP_OPTION_STRING         5
#define SIPP_OPTION_ARGI           6
#define SIPP_OPTION_TIME_SEC       7
#define SIPP_OPTION_FLOAT          8
#define SIPP_OPTION_BOOL          10
#define SIPP_OPTION_VERSION       11
#define SIPP_OPTION_TRANSPORT     12
#define SIPP_OPTION_IP            14
#define SIPP_OPTION_MAX_SOCKET    15
#define SIPP_OPTION_CSEQ          16
#define SIPP_OPTION_SCENARIO      17
#define SIPP_OPTION_RSA           18
#define SIPP_OPTION_LIMIT         19
#define SIPP_OPTION_USERS         20
#define SIPP_OPTION_KEY           21
#define SIPP_OPTION_3PCC          22
#define SIPP_OPTION_TDMMAP        23
#define SIPP_OPTION_TIME_MS       24
#define SIPP_OPTION_SLAVE_CFG     25
#define SIPP_OPTION_3PCC_EXTENDED 26
#define SIPP_OPTION_INPUT_FILE    27
#define SIPP_OPTION_TIME_MS_LONG  28
#define SIPP_OPTION_LONG          29
#define SIPP_OPTION_LONG_LONG     30
#define SIPP_OPTION_DEFAULTS      31
#define SIPP_OPTION_OOC_SCENARIO  32
#define SIPP_OPTION_INDEX_FILE    33
#define SIPP_OPTION_VAR           34
#define SIPP_OPTION_RTCHECK       35
#define SIPP_OPTION_LFNAME        36
#define SIPP_OPTION_LFOVERWRITE   37
#define SIPP_OPTION_PLUGIN        38
#define SIPP_OPTION_NEED_SCTP     39
#define SIPP_OPTION_RX_SCENARIO   40
#define SIPP_OPTION_RX_INPUT_FILE 41
#define SIPP_OPTION_NO_DEFAULTS   42
#define SIPP_OPTION_RATE          43
#define SIPP_HELP_TEXT_HEADER    255

static char *call_id_mode_string = nullptr;
static bool stop_after_csv = false;

static std::string lowercase_copy(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

static bool parse_call_id_mode(const char *value, int *mode)
{
    std::string lowered = lowercase_copy(value);

    if (lowered == "default" || lowered == "format" || lowered == "legacy") {
        *mode = CID_MODE_FORMAT;
        return true;
    }
    if (lowered == "uuid") {
        *mode = CID_MODE_UUID;
        return true;
    }
    if (lowered == "uuid-compact" || lowered == "uuidcompact" || lowered == "uuid32") {
        *mode = CID_MODE_UUID_COMPACT;
        return true;
    }
    if (lowered == "random" || lowered == "random-hex") {
        *mode = CID_MODE_RANDOM;
        return true;
    }
    if (lowered == "timestamp" || lowered == "time") {
        *mode = CID_MODE_TIMESTAMP;
        return true;
    }

    return false;
}

struct wizard_scenario_option {
    const char *scenario_name;
    const char *description;
    bool needs_remote_host;
    bool use_scenario_file;
};

static const wizard_scenario_option wizard_scenarios[] = {
    {"uac", "Embedded UAC client scenario.", true, false},
    {"uas", "Embedded UAS server scenario.", false, false},
    {"regexp", "Embedded UAC scenario with regexp and variables.", true, false},
    {"branchc", "Embedded client branching scenario.", true, false},
    {"branchs", "Embedded server branching scenario.", false, false},
#ifdef PCAPPLAY
    {"uac_pcap", "Embedded UAC scenario with PCAP media playback.", true, false},
#endif
    {"custom", "Custom XML scenario file.", false, true},
};

static std::string trim_copy(const std::string &value)
{
    size_t first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return "";
    }

    size_t last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

static bool wizard_cancelled(const std::string &value)
{
    std::string lowered = lowercase_copy(trim_copy(value));
    return lowered == "q" || lowered == "quit" || lowered == "exit";
}

static bool wizard_prompt_line(const std::string &prompt, std::string *result, const char *default_value = nullptr)
{
    std::cout << prompt;
    std::cout.flush();

    /* Treat EOF the same as cancellation so non-interactive callers stop cleanly. */
    if (!std::getline(std::cin, *result)) {
        std::cout << "\n";
        return false;
    }

    /* Normalize every answer before testing cancellation or applying defaults. */
    *result = trim_copy(*result);
    if (wizard_cancelled(*result)) {
        return false;
    }

    if (result->empty() && default_value) {
        *result = default_value;
    }

    return true;
}

static bool parse_transport_choice(const std::string &value, std::string *transport_arg)
{
    static const struct {
        const char *name;
        char code;
    } transports[] = {
        {"udp", 'u'},
        {"tcp", 't'},
        {"tls", 'l'},
#ifdef USE_SCTP
        {"sctp", 's'},
#endif
    };

    std::string lowered = lowercase_copy(trim_copy(value));

    for (const auto &transport : transports) {
        /* A friendly name means the default single socket per transport. */
        if (lowered == transport.name) {
            *transport_arg = std::string(1, transport.code) + "1";
            return true;
        }
        /* Also accept the -t values themselves, so 'un' and 'ui' stay reachable.
         * A per-IP socket is only valid for UDP, as -t itself enforces. */
        if (lowered.size() == 2 && lowered[0] == transport.code &&
                (lowered[1] == '1' || lowered[1] == 'n' ||
                 (lowered[1] == 'i' && transport.code == 'u'))) {
            *transport_arg = std::move(lowered);
            return true;
        }
    }

    return false;
}

static std::vector<std::string> split_simple_args(const std::string &input)
{
    std::vector<std::string> result;
    std::istringstream words(input);
    std::string word;

    /* Keep parsing intentionally simple: this mirrors a shell-style word list. */
    while (words >> word) {
        result.push_back(std::move(word));
    }

    return result;
}

static bool command_arg_needs_quotes(const std::string &arg)
{
    if (arg.empty()) {
        return true;
    }

    for (unsigned char c : arg) {
        if (!std::isalnum(c) && c != '-' && c != '_' && c != '.' &&
                c != '/' && c != ':' && c != '@' && c != '%' &&
                c != '+' && c != '=') {
            return true;
        }
    }

    return false;
}

static std::string quote_command_arg(const std::string &arg)
{
    if (!command_arg_needs_quotes(arg)) {
        return arg;
    }

    std::string quoted = "'";
    for (char c : arg) {
        if (c == '\'') {
            quoted += "'\\''";
        } else {
            quoted += c;
        }
    }
    quoted += "'";

    return quoted;
}

static bool should_launch_startup_wizard(int argc)
{
    /* Only interrupt bare interactive launches; scripted invocations keep argv intact.
     * argc == 0 has no argv[0] to build a command from, so leave it to help(). */
    return argc == 1 && isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
}

/* Collect interactive answers and translate them into normal SIPp command options. */
static std::vector<std::string> launch_startup_wizard(const char *program_name)
{
    std::vector<std::string> args;
    const wizard_scenario_option *scenario_choice = nullptr;
    std::string input;
    std::string transport_arg = "u1";
    std::string scenario_path;
    std::string remote_host_value;
    std::string service_value;
    std::string rate_value;
    std::string max_calls_value;
    std::string concurrent_calls_value;
    std::string extra_args;
    bool custom_scenario_uses_remote_host = false;

    std::cout
        << "\nSIPp startup wizard\n"
        << "Press Enter to accept defaults. Type 'q' to quit.\n\n";

    /* Choose the scenario first because later prompts depend on its role. */
    while (!scenario_choice) {
        std::cout << "Scenario:\n";
        for (size_t i = 0; i < sizeof(wizard_scenarios) / sizeof(wizard_scenarios[0]); ++i) {
            std::cout << "  " << (i + 1) << ") " << wizard_scenarios[i].scenario_name
                      << " - " << wizard_scenarios[i].description << "\n";
        }
        std::cout << "\n";

        if (!wizard_prompt_line("Choose a scenario [1]: ", &input, "1")) {
            return {};
        }

        std::string lowered = lowercase_copy(input);
        size_t numeric_choice = 0;
        /* Accept either the displayed number or the scenario name. */
        if (!lowered.empty() &&
                std::all_of(lowered.begin(), lowered.end(),
                            [](unsigned char c) { return std::isdigit(c) != 0; })) {
            numeric_choice = static_cast<size_t>(strtoul(lowered.c_str(), nullptr, 10));
        }

        if (numeric_choice >= 1 &&
                numeric_choice <= (sizeof(wizard_scenarios) / sizeof(wizard_scenarios[0]))) {
            scenario_choice = &wizard_scenarios[numeric_choice - 1];
            continue;
        }

        for (const wizard_scenario_option &candidate : wizard_scenarios) {
            if (lowered == lowercase_copy(candidate.scenario_name)) {
                scenario_choice = &candidate;
                break;
            }
        }

        if (!scenario_choice) {
            std::cout << "Unknown scenario choice. Please select one of the listed items.\n\n";
        }
    }

    /* File-based scenarios need a readable XML path and may still be client-side. */
    if (scenario_choice->use_scenario_file) {
        while (true) {
            if (!wizard_prompt_line("Path to XML scenario file: ", &scenario_path)) {
                return {};
            }
            if (scenario_path.empty()) {
                std::cout << "A scenario path is required.\n";
                continue;
            }
            if (access(scenario_path.c_str(), R_OK) != 0) {
                std::cout << "Unable to read '" << scenario_path << "'. Try another path.\n";
                continue;
            }
            break;
        }

        while (true) {
            if (!wizard_prompt_line("Does this scenario send calls to a remote host? [y/N]: ",
                                    &input, "n")) {
                return {};
            }

            /* A custom XML scenario can be either client-side or server-side. */
            std::string lowered = lowercase_copy(input);
            if (lowered == "y" || lowered == "yes") {
                custom_scenario_uses_remote_host = true;
                break;
            }
            if (lowered == "n" || lowered == "no") {
                custom_scenario_uses_remote_host = false;
                break;
            }

            std::cout << "Please answer y or n.\n";
        }
    }

    /* Client scenarios need a target host; server-style scenarios can bind locally. */
    if (scenario_choice->needs_remote_host || custom_scenario_uses_remote_host) {
        if (!wizard_prompt_line("Remote host[:port] [127.0.0.1]: ", &remote_host_value, "127.0.0.1")) {
            return {};
        }
    }

    /* Keep the transport choices aligned with the features compiled into this build. */
    while (true) {
#ifdef USE_SCTP
        const char *transport_prompt = "Transport [udp/tcp/tls/sctp] (default udp): ";
#else
        const char *transport_prompt = "Transport [udp/tcp/tls] (default udp): ";
#endif
        if (!wizard_prompt_line(transport_prompt, &input, "udp")) {
            return {};
        }
        if (parse_transport_choice(input, &transport_arg)) {
            break;
        }
        std::cout << "Unknown transport. Use udp, tcp, tls";
#ifdef USE_SCTP
        std::cout << ", or sctp";
#endif
        std::cout << ".\n";
    }

    /* Built-in client scenarios use -s for the request URI user. */
    if (scenario_choice->needs_remote_host) {
        if (!wizard_prompt_line("Request URI user (-s) [service]: ", &service_value, DEFAULT_SERVICE)) {
            return {};
        }
    }

    /* Load-generation limits are only useful once SIPp is placing outbound calls. */
    if (scenario_choice->needs_remote_host || custom_scenario_uses_remote_host) {
        if (!wizard_prompt_line("Call rate (-r) [10]: ", &rate_value, "10")) {
            return {};
        }
        if (!wizard_prompt_line("Max calls (-m, blank for unlimited): ", &max_calls_value)) {
            return {};
        }
        if (!wizard_prompt_line("Max simultaneous calls (-l, optional): ", &concurrent_calls_value)) {
            return {};
        }
    }

    if (!wizard_prompt_line("Extra SIPp options (optional, space-separated, no quoting): ",
                            &extra_args)) {
        return {};
    }

    /* Render the collected answers back into the same argv shape normal parsing uses. */
    args.push_back(program_name);
    if (!remote_host_value.empty()) {
        args.push_back(std::move(remote_host_value));
    }

    if (scenario_choice->use_scenario_file) {
        args.push_back("-sf");
        args.push_back(std::move(scenario_path));
    } else {
        args.push_back("-sn");
        args.push_back(scenario_choice->scenario_name);
    }

    args.push_back("-t");
    args.push_back(std::move(transport_arg));

    if (!service_value.empty()) {
        args.push_back("-s");
        args.push_back(std::move(service_value));
    }
    if (!rate_value.empty()) {
        args.push_back("-r");
        args.push_back(std::move(rate_value));
    }
    if (!max_calls_value.empty()) {
        args.push_back("-m");
        args.push_back(std::move(max_calls_value));
    }
    if (!concurrent_calls_value.empty()) {
        args.push_back("-l");
        args.push_back(std::move(concurrent_calls_value));
    }

    /* Preserve advanced options without trying to duplicate the main option parser here. */
    std::vector<std::string> extra_words = split_simple_args(extra_args);
    args.insert(args.end(), std::make_move_iterator(extra_words.begin()),
                std::make_move_iterator(extra_words.end()));

    std::cout << "\nCommand:\n  ";
    for (size_t i = 0; i < args.size(); ++i) {
        if (i != 0) {
            std::cout << " ";
        }
        std::cout << quote_command_arg(args[i]);
    }
    std::cout << "\n\n";

    /* Let the user review the exact command before SIPp continues startup. */
    if (!wizard_prompt_line("Run this command now? [Y/n]: ", &input, "y")) {
        return {};
    }
    std::string lowered = lowercase_copy(std::move(input));
    if (!(lowered == "y" || lowered == "yes")) {
        std::cout << "Wizard cancelled.\n";
        return {};
    }

    return args;
}

/* Put each option, its help text, and type in this table, which keeps
 * its own layout. */
// clang-format off
struct sipp_option options_table[] = {
    {"h", nullptr, SIPP_OPTION_HELP, nullptr, 0},
    {"help", nullptr, SIPP_OPTION_HELP, nullptr, 0},

    {"", "Scenario file options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"sd", "Dumps a default scenario (embedded in the SIPp executable)", SIPP_OPTION_SCENARIO, nullptr, 0},
    {"sf", "Loads an alternate XML scenario file.  To learn more about XML scenario syntax, use the -sd option to dump embedded scenarios. They contain all the necessary help.", SIPP_OPTION_SCENARIO, nullptr, 2},
    {"rxsf", "Loads an alternate receive xml scenario file as the second scenario - enabling a mixture of originating and terminating calls to be executed.\n"
     "If this is included then the second scenario MUST be a server mode scenario, and the first scenario (specified in -sf / -sn) MUST be a client-mode scenario.\n"
     "If both -rxsf and -rxsn are omitted then only a single scenario is executed.", SIPP_OPTION_RX_SCENARIO, NULL, 2},
    {"rxsn", "Use a default scenario (embedded in the SIPp executable) as the receive scenario, as -rxsf does with a file.", SIPP_OPTION_RX_SCENARIO, NULL, 2},
    {"oocsf", "Load out-of-call scenario.", SIPP_OPTION_OOC_SCENARIO, nullptr, 2},
    {"oocsn", "Load out-of-call scenario.", SIPP_OPTION_OOC_SCENARIO, nullptr, 2},
    {
        "sn", "Use a default scenario (embedded in the SIPp executable). If this option is omitted, the Standard SipStone UAC scenario is loaded.\n"
        "Available values in this version:\n\n"
        "- 'uac'      : Standard SipStone UAC (default).\n"
        "- 'uas'      : Simple UAS responder.\n"
        "- 'regexp'   : Standard SipStone UAC - with regexp and variables.\n"
        "- 'branchc'  : Branching and conditional branching in scenarios - client.\n"
        "- 'branchs'  : Branching and conditional branching in scenarios - server.\n\n"
        "Default 3pcc scenarios (see -3pcc option):\n\n"
        "- '3pcc-C-A' : Controller A side (must be started after all other 3pcc scenarios)\n"
        "- '3pcc-C-B' : Controller B side.\n"
        "- '3pcc-A'   : A side.\n"
        "- '3pcc-B'   : B side.\n", SIPP_OPTION_SCENARIO, nullptr, 2
    },

    {"", "IP, port and protocol options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
        {
        "t", "Set the transport mode:\n"
        "- u1: UDP with one socket (default),\n"
        "- un: UDP with one socket per call,\n"
        "- ui: UDP with one socket per IP address. The IP addresses must be defined in the injection file.\n"
        "- t1: TCP with one socket,\n"
        "- tn: TCP with one socket per call,\n"
        "- l1: TLS with one socket,\n"
        "- ln: TLS with one socket per call,\n"
        "- w1: SIP over WebSocket (WS, RFC 7118) on TCP with one socket,\n"
        "- wn: WS with one socket per call,\n"
        "- x1: SIP over secure WebSocket (WSS) on TLS with one socket,\n"
        "- xn: WSS with one socket per call,\n"
#ifdef USE_SCTP
        "- s1: SCTP with one socket,\n"
        "- sn: SCTP with one socket per call,\n"
#endif
        , SIPP_OPTION_TRANSPORT, nullptr, 1
    },
    {"i", "Set the local IP address for 'Contact:','Via:', and 'From:' headers. Default is primary host IP address. A host name (remote host, -rsa, setdest) that resolves to several addresses prefers one in the family of the -i address.\n", SIPP_OPTION_IP, &local_ip, 1},
    {"p", "Set the local port number.  Default is a random free port chosen by the system.", SIPP_OPTION_INT, &user_port, 1},
    {"bind_local", "Bind socket to local IP address, i.e. the local IP address is used as the source IP address.  If SIPp runs in server mode it will only listen on the local IP address instead of all IP addresses.", SIPP_OPTION_SETFLAG, &bind_local, 1},
#ifdef SO_BINDTODEVICE
    {"bind_to_device", "Bind socket to the specified network device. Requires superuser permissions.", SIPP_OPTION_STRING, &bind_to_device_name, 1},
#endif
    {"ci", "Set the local control IP address", SIPP_OPTION_IP, &control_ip, 1},
    {"cp", "Set the local control port number. Default is 8888.", SIPP_OPTION_INT, &control_port, 1},
    {"max_socket", "Set the max number of call sockets to open simultaneously, if you use one socket per call (-t un, tn, ln). The main, control and stdin sockets don't count. Once this limit is reached, traffic is distributed over the sockets already opened. Default value is 50000", SIPP_OPTION_MAX_SOCKET, nullptr, 1},
    {"max_reconnect", "Set the maximum number of times a connection that fails is made again (-1: no limit). Default is 0.", SIPP_OPTION_INT, &reset_number, 1},
    {"reconnect_close", "Should calls be closed on reconnect? If false, they go on on the new connection, which gets what the old one did not take and a request it took with no response yet, as in a failover.", SIPP_OPTION_BOOL, &reset_close, 1},
    {"reconnect_sleep", "How long (in milliseconds) to sleep between the close and reconnect?", SIPP_OPTION_TIME_MS, &reset_sleep, 1},
    {"rsa", "Set the remote sending address to host:port for sending the messages.", SIPP_OPTION_RSA, nullptr, 2},
    {"round_robin", "Send each new call to the next address of the remote host, in turn, when its name has several (DNS round robin). They are looked up once, at startup, in the family of the first one, and [remote_ip] is the call's. It needs UDP or one socket per call (-t un, tn, ln...).", SIPP_OPTION_SETFLAG, &round_robin, 1},

    {"tls_cert", "Set the name for TLS Certificate file, which may be followed by its intermediate CA certificates. Default is 'cacert.pem'. A client goes without a certificate when neither -tls_cert nor -tls_key is given and neither default file exists", SIPP_OPTION_STRING, &tls_cert_name, 1},
    {"tls_key", "Set the name for TLS Private Key file. Default is 'cakey.pem' (see -tls_cert)", SIPP_OPTION_STRING, &tls_key_name, 1},
    {"tls_ca", "Set the name for TLS CA file. If not specified, X509 verification is not activated.", SIPP_OPTION_STRING, &tls_ca_name, 1},
    {"tls_crl", "Set the name for Certificate Revocation List file. If not specified, X509 CRL is not activated.", SIPP_OPTION_STRING, &tls_crl_name, 1},
    {"tls_version", "Set the TLS protocol version to use (1.0, 1.1, 1.2, 1.3) -- default is autonegotiate", SIPP_OPTION_FLOAT, &tls_version, 1},
    {"tls_handshake_timeout", "Set how long a TLS handshake may take before its connection is dropped. SIPp handles nothing else meanwhile. 0 means no limit. Default is 10s; default unit is ms.", SIPP_OPTION_TIME_MS, &tls_handshake_timeout, 1},
    {"ws_path", "Set the path that a WebSocket client (-t w1, wn, x1 or xn) asks for in its handshake. Default is '/'.", SIPP_OPTION_STRING, &ws_path, 1},
    {"ws_handshake_timeout", "Set how long a WebSocket handshake may take: a client that gets no answer in time, and a server that gets no request, drop the connection. 0 means no limit. Default is 10s; default unit is ms.", SIPP_OPTION_TIME_MS, &ws_handshake_timeout, 1},

#ifdef USE_SCTP
    {"multihome", "Set multihome address for SCTP", SIPP_OPTION_IP, &multihome_ip, 1},
    {"heartbeat", "Set heartbeat interval in ms for SCTP", SIPP_OPTION_INT, &heartbeat, 1},
    {"assocmaxret", "Set association max retransmit counter for SCTP", SIPP_OPTION_INT, &assocmaxret, 1},
    {"pathmaxret", "Set path max retransmit counter for SCTP", SIPP_OPTION_INT, &pathmaxret, 1},
    {"pmtu", "Set path MTU for SCTP", SIPP_OPTION_INT, &pmtu, 1},
    {"gracefulclose", "If true, SCTP association will be closed with SHUTDOWN (default).\n If false, SCTP association will be closed by ABORT.\n", SIPP_OPTION_BOOL, &gracefulclose, 1},
#else
    {"multihome", nullptr, SIPP_OPTION_NEED_SCTP, nullptr, 1},
    {"heartbeat", nullptr, SIPP_OPTION_NEED_SCTP, nullptr, 1},
    {"assocmaxret", nullptr, SIPP_OPTION_NEED_SCTP, nullptr, 1},
    {"pathmaxret", nullptr, SIPP_OPTION_NEED_SCTP, nullptr, 1},
    {"pmtu", nullptr, SIPP_OPTION_NEED_SCTP, nullptr, 1},
    {"gracefulclose", nullptr, SIPP_OPTION_NEED_SCTP, nullptr, 1},
#endif


   {"", "SIPp overall behavior options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
   {"v", "Display version and copyright information.", SIPP_OPTION_VERSION, nullptr, 0},
   {"bg", "Launch SIPp in background mode.", SIPP_OPTION_SETFLAG, &backgroundMode, 1},
   {"nostdin", "Disable stdin.\n", SIPP_OPTION_SETFLAG, &nostdin, 1},
   {"plugin", "Load a plugin.", SIPP_OPTION_PLUGIN, nullptr, 1},
   {"lua_file", "Load a Lua file, whose functions <exec lua=\"function arg ...\"/> calls.", SIPP_OPTION_ARGI, &argiLuaFile, 1},
   {"sleep", "How long to sleep for at startup. Default unit is seconds.", SIPP_OPTION_TIME_SEC, &sleeptime, 1},
   {"skip_rlimit", "Do not perform rlimit tuning of file descriptor limits.  Default: false.", SIPP_OPTION_SETFLAG, &skip_rlimit, 1},
   {"buff_size", "Set the send and receive buffer size.", SIPP_OPTION_INT, &buff_size, 1},
   {"sendbuffer_warn", "Exit with an error on a failure to send a message SIPp makes itself (such as an automatic answer or an abort's BYE), instead of the default warning.", SIPP_OPTION_BOOL, &sendbuffer_warn, 1},
   {"lost", "Set the number of packets to lose by default (scenario specifications override this value).", SIPP_OPTION_FLOAT, &global_lost, 1},
   {"key", "keyword value\nSet the generic parameter named \"keyword\" to \"value\".", SIPP_OPTION_KEY, nullptr, 1},
   {"set", "variable value\nSet the global variable parameter named \"variable\" to \"value\".", SIPP_OPTION_VAR, nullptr, 3},
   {"tdmmap", "Generate and handle a table of TDM circuits.\n"
    "A circuit must be available for the call to be placed.\n"
    "Format: -tdmmap {0-3}{99}{5-8}{1-31}", SIPP_OPTION_TDMMAP, nullptr, 1},
   {"dynamicStart", "variable value\nSet the start offset of dynamic_id variable",  SIPP_OPTION_INT, &startDynamicId, 1},
   {"dynamicMax",   "variable value\nSet the maximum of dynamic_id variable     ",   SIPP_OPTION_INT, &maxDynamicId,   1},
   {"dynamicStep",  "variable value\nSet the increment of dynamic_id variable",      SIPP_OPTION_INT, &stepDynamicId,  1},


    {"", "Call behavior options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"aa", "Enable automatic 200 OK answer for INFO, NOTIFY, OPTIONS and UPDATE.", SIPP_OPTION_SETFLAG, &auto_answer, 1},
    {"base_cseq", "Start value of [cseq] for each call.", SIPP_OPTION_CSEQ, nullptr, 1},
    {"cid_str", "Call ID string (default %u-%p@%s).  %u=call_number, %s=ip_address, %p=process_number, %r=random_integer, %%=% (in any order).", SIPP_OPTION_STRING, &call_id_string, 1},
    {"cid_type", "Call ID generation mode. Values: default (aliases: format, legacy), uuid, uuid-compact (aliases: uuidcompact, uuid32), random (alias: random-hex), timestamp (alias: time). Modes other than default ignore -cid_str.", SIPP_OPTION_STRING, &call_id_mode_string, 1},
    {"d", "Controls the length of calls. More precisely, this controls the duration of 'pause' instructions in the scenario, if they do not have a 'milliseconds' section. Default value is 0 and default unit is milliseconds.", SIPP_OPTION_TIME_MS, &duration, 1},
    {"deadcall_wait", "How long the Call-ID and final status of calls should be kept to improve message and error logs (default unit is ms).", SIPP_OPTION_TIME_MS, &deadcall_wait, 1},
    {"auth_uri", "Force the value of the URI for authentication.\n"
     "By default, the URI is composed of remote_ip:remote_port.", SIPP_OPTION_STRING, &auth_uri, 1},
    {"au", "Set authorization username for authentication challenges. Default is taken from -s argument", SIPP_OPTION_STRING, &auth_username, 1},
    {"ap", "Set the password for authentication challenges. Default is 'password'", SIPP_OPTION_STRING, &auth_password, 1},
    {"s", "Set the username part of the request URI. Default is 'service'.", SIPP_OPTION_STRING, &service, 1},
    {"default_behaviors", "Set the default behaviors that SIPp will use.  Possible values are:\n"
     "- all\tUse all default behaviors\n"
     "- none\tUse no default behaviors\n"
     "- bye\tSend byes for aborted calls\n"
     "- abortunexp\tAbort calls on unexpected messages\n"
     "- pingreply\tReply to ping requests\n"
     "- cseq\tCheck CSeq of ACKs\n"
     "If a behavior is prefaced with a -, then it is turned off.  Example: all,-bye\n",
     SIPP_OPTION_DEFAULTS, &default_behaviors, 1},
    {"nd", "No Default. Disable all default behavior of SIPp which are the following:\n"
     "- On UDP retransmission timeout, abort the call by sending a BYE or a CANCEL\n"
     "- On receive timeout with no ontimeout attribute, abort the call by sending a BYE or a CANCEL\n"
     "- On unexpected BYE send a 200 OK and close the call\n"
     "- On unexpected CANCEL send a 200 OK and close the call\n"
     "- On unexpected PING send a 200 OK and continue the call\n"
     "- On unexpected ACK CSeq do nothing\n"
     "- On any other unexpected message, abort the call by sending a BYE or a CANCEL\n",
     SIPP_OPTION_NO_DEFAULTS, &default_behaviors, 1},
    {"pause_msg_ign", "Ignore the messages received during a pause defined in the scenario ", SIPP_OPTION_SETFLAG, &pause_msg_ign, 1},
    {"callid_slash_ign", "Don't treat a triple-slash in Call-IDs as indicating an extra SIPp prefix.", SIPP_OPTION_SETFLAG, &callidSlash, 1},


    {"", "Injection file options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"rxinf", "Inject values from an external CSV file during calls into the scenarios.\n"
     "First line of this file say whether the data is to be read in sequence (SEQUENTIAL), random (RANDOM), or user (USER) order.\n"
      "Each line corresponds to one call and has one or more ';' delimited data fields. Those fields can be referred as [field0], [field1], ... in the xml scenario file.  Several CSV files can be used simultaneously (syntax: -inf f1.csv -inf f2.csv ...)", SIPP_OPTION_RX_INPUT_FILE, NULL, 1},
    {"inf", "Inject values from an external CSV file during calls into the scenarios.\n"
     "First line of this file say whether the data is to be read in sequence (SEQUENTIAL), random (RANDOM), or user (USER) order.\n"
     "Each line corresponds to one call and has one or more ';' delimited data fields. Those fields can be referred as [field0], [field1], ... in the xml scenario file.  Several CSV files can be used simultaneously (syntax: -inf f1.csv -inf f2.csv ...)", SIPP_OPTION_INPUT_FILE, nullptr, 1},
    {"infindex", "file field\nCreate an index of file using field.  For example -inf ../path/to/users.csv -infindex users.csv 0 creates an index on the first key.", SIPP_OPTION_INDEX_FILE, nullptr, 1 },
    {"ip_field", "Set which field from the injection file contains the IP address from which the client will send its messages.\n"
     "If this option is omitted and the '-t ui' option is present, then field 0 is assumed.\n"
     "Use this option together with '-t ui'", SIPP_OPTION_INT, &peripfield, 1},


    {"", "RTP behaviour options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"mi", "Set the local media IP address (default: local primary host IP address)", SIPP_OPTION_IP, &media_ip, 1},
    {"rtp_echo", "Enable RTP echo. RTP/UDP packets received on media port are echoed to their sender.\n"
     "RTP/UDP packets coming on this port + 2 are also echoed to their sender (used for sound and video echo).",
     SIPP_OPTION_SETFLAG, &rtp_echo_enabled, 1},
    {"mb", "Set the RTP echo buffer size (default: 2048).", SIPP_OPTION_INT, &media_bufsize, 1},
    {"min_rtp_port", "Minimum port number for RTP socket range.", SIPP_OPTION_INT, &min_rtp_port, 1},
    {"max_rtp_port", "Maximum port number for RTP socket range.", SIPP_OPTION_INT, &max_rtp_port, 1},
    {"mp", "Sets -min_rtp_port for backwards compatibility.", SIPP_OPTION_INT, &min_rtp_port, 1},
    {"rtp_shared_port", "Use one local port for the audio RTP of all calls, the first free one from -min_rtp_port, and one for the video, from two above it, each with the next port for RTCP, rather than ports for each call.\n"
     "A received packet is of the call whose peer signalled its source address in the SDP; of calls whose peers have the same address, or none, the one whose SSRC it has (a=ssrc). Others are dropped. Implies -random_base_ssrc.",
     SIPP_OPTION_SETFLAG, &rtp_shared_port, 1},
    {"pcap_call_ssrc", "Send play_pcap_audio and play_dtmf with the SSRC [rtpstream_audio_ssrc] gives, and play_pcap_video with that of [rtpstream_video_ssrc], which each call has its own of, rather than with the captured SSRC, the same in every call. Not for captured SRTP, whose authentication it breaks.",
     SIPP_OPTION_SETFLAG, &pcap_call_ssrc, 1},
    {"rtp_payload", "RTP default payload type.", SIPP_OPTION_INT, &rtp_default_payload, 1},
    {"rtp_threadtasks", "RTP number of playback tasks (calls) per thread (default: 50).", SIPP_OPTION_INT, &rtp_tasks_per_thread, 1},
    {"rtp_buffsize", "Set the rtp socket send/receive buffer size.", SIPP_OPTION_INT, &rtp_buffsize, 1},
    {"rtpcheck_debug", "Write RTP check debug information to file", SIPP_OPTION_SETFLAG, &rtpcheck_debug, 1},
    {"srtpcheck_debug", "Write SRTP check debug information to file", SIPP_OPTION_SETFLAG, &srtpcheck_debug, 1},
    {"audiotolerance", "Audio error tolerance for RTP checks (0.0-1.0) -- default: 1.0", SIPP_OPTION_FLOAT, &audiotolerance, 1},
    {"videotolerance", "Video error tolerance for RTP checks (0.0-1.0) -- default: 1.0", SIPP_OPTION_FLOAT, &videotolerance, 1},
    {"random_base_ssrc", "Use a random base SSRC for RTP streams instead of default value 0xCA110000", SIPP_OPTION_SETFLAG, &random_base_ssrc, 1},

    {"", "Call rate options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"r", "Set the call rate (in calls per seconds).  This value can be"
     "changed during test by pressing '+', '_', '*' or '/'. Default is 10.\n"
     "pressing '+' key to increase call rate by 1 * rate_scale,\n"
     "pressing '-' key to decrease call rate by 1 * rate_scale,\n"
     "pressing '*' key to increase call rate by 10 * rate_scale,\n"
     "pressing '/' key to decrease call rate by 10 * rate_scale.\n",
     SIPP_OPTION_RATE, &rate, 1},
    {"rp", "Specify the rate period for the call rate.  Default is 1 second and default unit is milliseconds.  This allows you to have n calls every m milliseconds (by using -r n -rp m).\n"
     "Example: -r 7 -rp 2000 ==> 7 calls every 2 seconds.\n         -r 10 -rp 5s => 10 calls every 5 seconds.", SIPP_OPTION_TIME_MS, &rate_period_ms, 1},
    {"rate_scale", "Control the units for the '+', '-', '*', and '/' keys.", SIPP_OPTION_FLOAT, &rate_scale, 1},

    {"rate_increase", "Specify the rate increase every -rate_interval units (default is seconds).  This allows you to increase the load for each independent logging period.\n"
     "Example: -rate_increase 10 -rate_interval 10s\n"
     "  ==> increase calls by 10 every 10 seconds.", SIPP_OPTION_INT, &rate_increase, 1},
    {"rate_max", "If -rate_increase is set, then quit after the rate reaches this value.\n"
     "Example: -rate_increase 10 -rate_max 100\n"
     "  ==> increase calls by 10 until 100 cps is hit.", SIPP_OPTION_INT, &rate_max, 1},
    {"rate_interval", "Set the interval by which the call rate is increased. Defaults to the value of -fd.", SIPP_OPTION_TIME_SEC, &rate_increase_freq, 1},
    {"no_rate_quit", "If -rate_increase is set, do not quit after the rate reaches -rate_max.", SIPP_OPTION_UNSETFLAG, &rate_quit, 1},

    {"l", "Set the maximum number of simultaneous calls. Once this limit is reached, traffic is decreased until the number of open calls goes down. Default:\n"
     "  (3 * call_duration (s) * rate).", SIPP_OPTION_LIMIT, nullptr, 1},
    {"m", "Stop the test and exit when 'calls' calls are processed", SIPP_OPTION_LONG, &stop_after, 1},
    {"m_csv", "Stop the test and exit when as many calls as the first -inf file has lines are processed, e.g. to use each line of a SEQUENTIAL file once.", SIPP_OPTION_SETFLAG, &stop_after_csv, 1},
    {"users", "Instead of starting calls at a fixed rate, begin 'users' calls at startup, and keep the number of calls constant. With -r, start them at that rate rather than all at once.", SIPP_OPTION_USERS, nullptr, 1},


    {"", "Retransmission and timeout options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"recv_timeout", "Global receive timeout. Default unit is milliseconds. If the expected message is not received, the call times out and is aborted.", SIPP_OPTION_TIME_MS_LONG, &defl_recv_timeout, 1},
    {"send_timeout", "Global send timeout. Default unit is milliseconds. If a message is not sent (due to congestion), the call times out and is aborted.", SIPP_OPTION_TIME_MS_LONG, &defl_send_timeout, 1},
    {"timeout", "Global timeout. Default unit is seconds.  If this option is set, SIPp quits after nb units (-timeout 20s quits after 20 seconds).", SIPP_OPTION_TIME_SEC, &global_timeout, 1},
    {"timeout_error", "SIPp fails if the global timeout is reached (-timeout option required).", SIPP_OPTION_SETFLAG, &timeout_error, 1},
    {"max_retrans", "Maximum number of UDP retransmissions before call ends on timeout.  Default is 5 for INVITE transactions and 9 for others.", SIPP_OPTION_INT, &max_udp_retrans, 1},
    {"max_invite_retrans", "Maximum number of UDP retransmissions for invite transactions before call ends on timeout.", SIPP_OPTION_INT, &max_invite_retrans, 1},
    {"max_non_invite_retrans", "Maximum number of UDP retransmissions for non-invite transactions before call ends on timeout.", SIPP_OPTION_INT, &max_non_invite_retrans, 1},
    {"nr", "Disable retransmission in UDP mode.", SIPP_OPTION_UNSETFLAG, &retrans_enabled, 1},
    {"rtcheck", "Select the retransmission detection method: full (default) or loose.", SIPP_OPTION_RTCHECK, &rtcheck, 1},
    {"T2", "Global T2-timer in milli seconds", SIPP_OPTION_TIME_MS, &global_t2, 1},


    {"", "Third-party call control options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"3pcc", "Launch the tool in 3pcc mode (\"Third Party call control\"). The passed IP address depends on the 3PCC role.\n"
     "- When the first twin command is 'sendCmd' then this is the address of the remote twin socket.  SIPp will try to connect to this address:port to send the twin command (This instance must be started after all other 3PCC scenarios).\n"
     "    Example: 3PCC-C-A scenario.\n"
     "- When the first twin command is 'recvCmd' then this is the address of the local twin socket. SIPp will open this address:port to listen for twin command.\n"
     "    Example: 3PCC-C-B scenario.", SIPP_OPTION_3PCC, nullptr, 1},
    {"master","3pcc extended mode: indicates the master number", SIPP_OPTION_3PCC_EXTENDED, &master_name, 1},
    {"slave", "3pcc extended mode: indicates the slave number", SIPP_OPTION_3PCC_EXTENDED, &slave_number, 1},
    {"slave_cfg", "3pcc extended mode: indicates the file where the master and slave addresses are stored", SIPP_OPTION_SLAVE_CFG, nullptr, 1},
    {"primary", "3pcc extended mode: same as -master", SIPP_OPTION_3PCC_EXTENDED, &master_name, 1},
    {"secondary", "3pcc extended mode: same as -slave", SIPP_OPTION_3PCC_EXTENDED, &slave_number, 1},
    {"secondary_cfg", "3pcc extended mode: same as -slave_cfg", SIPP_OPTION_SLAVE_CFG, nullptr, 1},

    {"", "Performance and watchdog options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"timer_resol", "Set the timer resolution. Default unit is milliseconds.  This option has an impact on timers precision. "
     "Small values allow more precise scheduling but impacts CPU usage. "
     "The default value is 1ms.", SIPP_OPTION_TIME_MS, &timer_resolution, 1},
    {"max_recv_loops", "Set the maximum number of messages received read per cycle. Increase this value for high traffic level.  The default value is 1000.", SIPP_OPTION_INT, &max_recv_loops, 1},
    {"max_sched_loops", "Set the maximum number of calls run per event loop. Increase this value for high traffic level.  The default value is 1000.", SIPP_OPTION_INT, &max_sched_loops, 1},

    {"watchdog_interval", "Set gap between watchdog timer firings.  Default is 400.", SIPP_OPTION_TIME_MS, &watchdog_interval, 1},
    {"watchdog_reset", "If the watchdog timer has not fired in more than this time period, then reset the max triggers counters.  Default is 10 minutes.", SIPP_OPTION_TIME_MS, &watchdog_reset, 1},
    {"watchdog_minor_threshold", "If it has been longer than this period between watchdog executions count a minor trip.  Default is 500.", SIPP_OPTION_TIME_MS, &watchdog_minor_threshold, 1},
    {"watchdog_major_threshold", "If it has been longer than this period between watchdog executions count a major trip.  Default is 3000.", SIPP_OPTION_TIME_MS, &watchdog_major_threshold, 1},
    {"watchdog_major_maxtriggers", "How many times the major watchdog timer can be tripped before the test is terminated.  Default is 10.", SIPP_OPTION_INT, &watchdog_major_maxtriggers, 1},
    {"watchdog_minor_maxtriggers", "How many times the minor watchdog timer can be tripped before the test is terminated.  Default is 120.", SIPP_OPTION_INT, &watchdog_minor_maxtriggers, 1},


    {"", "Tracing, logging and statistics options:", SIPP_HELP_TEXT_HEADER, nullptr, 0},
    {"f", "Set the statistics report frequency on screen. Default is 1 and default unit is seconds.", SIPP_OPTION_TIME_SEC, &report_freq, 1},

    {"trace_stat", "Dumps all statistics in <scenario_name>_<pid>.csv file. Use the '-h stat' option for a detailed description of the statistics file content.", SIPP_OPTION_SETFLAG, &dumpInFile, 1},
    {"stat_delimiter", "Set the delimiter for the statistics file", SIPP_OPTION_STRING, &stat_delimiter, 1},
    {"stf", "Set the file name to use to dump statistics", SIPP_OPTION_ARGI, &argiFileName, 1},
    {"fd", "Set the statistics dump log report frequency. Default is 60 and default unit is seconds.", SIPP_OPTION_TIME_SEC, &report_freq_dumpLog, 1},
    {"rfc3339", "Use timestamps in RFC3339 format.", SIPP_OPTION_SETFLAG, &rfc3339, -1},
    {"periodic_rtd", "Deprecated and ignored: the statistics file has periodic (P) and cumulative (C) repartition columns.", SIPP_OPTION_SETFLAG, &periodic_rtd, 1},

    {"trace_msg", "Displays sent and received SIP messages in <scenario file name>_<pid>_messages.log", SIPP_OPTION_SETFLAG, &useMessagef, 1},
    {"message_file", "Set the name of the message log file.", SIPP_OPTION_LFNAME, &message_lfi, 1},
    {"message_overwrite", "Overwrite the message log file (default true).", SIPP_OPTION_LFOVERWRITE, &message_lfi, 1},

    {"trace_shortmsg", "Displays sent and received SIP messages as CSV in <scenario file name>_<pid>_shortmessages.log", SIPP_OPTION_SETFLAG, &useShortMessagef, 1},
    {"shortmessage_file", "Set the name of the short message log file.", SIPP_OPTION_LFNAME, &shortmessage_lfi, 1},
    {"shortmessage_overwrite", "Overwrite the short message log file (default true).", SIPP_OPTION_LFOVERWRITE, &shortmessage_lfi, 1},

    {"trace_counts", "Dumps individual message counts in a CSV file.", SIPP_OPTION_SETFLAG, &useCountf, 1},

    {"trace_err", "Trace all unexpected messages in <scenario file name>_<pid>_errors.log.", SIPP_OPTION_SETFLAG, &print_all_responses, -1},
    {"error_file", "Set the name of the error log file.", SIPP_OPTION_LFNAME, &error_lfi, -1},
    {"error_overwrite", "Overwrite the error log file (default true).", SIPP_OPTION_LFOVERWRITE, &error_lfi, -1},

    {"trace_error_codes", "Dumps the SIP response codes of unexpected messages to <scenario file name>_<pid>_error_codes.log.", SIPP_OPTION_SETFLAG, &useErrorCodesf, 1},
//     {"trace_timeout", "Displays call ids for calls with timeouts in <scenario file name>_<pid>_timeout.log", SIPP_OPTION_SETFLAG, &useTimeoutf, 1},

    {"trace_calldebug", "Dumps debugging information about aborted calls to <scenario_name>_<pid>_calldebug.log file.", SIPP_OPTION_SETFLAG, &useCallDebugf, 1},
    {"calldebug_file", "Set the name of the call debug file.", SIPP_OPTION_LFNAME, &calldebug_lfi, 1},
    {"calldebug_overwrite", "Overwrite the call debug file (default true).", SIPP_OPTION_LFOVERWRITE, &calldebug_lfi, 1},

    {"trace_screen", "Dump statistic screens in the <scenario_name>_<pid>_screens.log file when quitting SIPp. Useful to get a final status report in background mode (-bg option).", SIPP_OPTION_SETFLAG, &useScreenf, 1},
    {"screen_file", "Set the name of the screen file.", SIPP_OPTION_LFNAME, &screen_lfi, 1},
    {"screen_overwrite", "Overwrite the screen file (default true).", SIPP_OPTION_LFOVERWRITE, &screen_lfi, 1},

    {"trace_rtt", "Allow tracing of all response times in <scenario file name>_<pid>_rtt.csv.", SIPP_OPTION_SETFLAG, &dumpInRtt, 1},
    {"rtt_freq", "freq is mandatory. Dump response times every freq calls in the log file defined by -trace_rtt. Default value is 200.",
     SIPP_OPTION_LONG, &report_freq_dumpRtt, 1},
    {"trace_rtp_rtt", "Trace the round-trip times of apattern/vpattern 7 probes in <scenario file name>_<pid>_rtp_rtt.csv: one row per probe stream, and one per -rtp_rtt_interval window.", SIPP_OPTION_SETFLAG, &dumpRtpRtt, 1},
    {"rtp_rtt_file", "Set the name of the RTP round-trip time file (-trace_rtp_rtt).", SIPP_OPTION_STRING, &rtp_rtt_file, 1},
    {"rtp_rtt_interval", "With -trace_rtp_rtt, write a call's round trips every this many ms (default 250; 0 writes only the call total).", SIPP_OPTION_LONG, &rtp_rtt_interval, 1},
    {"trace_probe_tags", "Trace the probe tag an echoing stream received, one row per call and media, in <scenario file name>_<pid>_probe_tags.csv.", SIPP_OPTION_SETFLAG, &dumpProbeTags, 1},
    {"probe_tags_file", "Set the name of the probe tag file (-trace_probe_tags).", SIPP_OPTION_STRING, &probe_tags_file, 1},


    {"trace_logs", "Allow tracing of <log> actions in <scenario file name>_<pid>_logs.log.", SIPP_OPTION_SETFLAG, &useLogf, 1},
    {"log_file", "Set the name of the log actions log file.", SIPP_OPTION_LFNAME, &log_lfi, 1},
    {"log_overwrite", "Overwrite the log actions log file (default true).", SIPP_OPTION_LFOVERWRITE, &log_lfi, 1},

    {"ringbuffer_files", "How many error, message, shortmessage and calldebug files should be kept after rotation?", SIPP_OPTION_INT, &ringbuffer_files, 1},
    {"ringbuffer_size", "How large should error, message, shortmessage and calldebug files be before they get rotated?", SIPP_OPTION_LONG_LONG, &ringbuffer_size, 1},
    {"max_log_size", "What is the limit for error, message, shortmessage and calldebug file sizes.", SIPP_OPTION_LONG_LONG, &max_log_size, 1},

};
// clang-format on

static struct sipp_option *find_option(const char* option) {
    int i;
    int max = sizeof(options_table)/sizeof(options_table[0]);

    /* Allow options to start with '-' or '--' */
    if (option[0] != '-') {
        return nullptr;
    }
    option++;
    if (option[0] == '-') {
        option++;
    }

    for (i = 0; i < max; i++) {
        if (options_table[i].type != SIPP_HELP_TEXT_HEADER && !strcmp(options_table[i].option, option)) {
            return &(options_table[i]);
        }
    }

    return nullptr;
}

/******************** Recv Poll Processing *********************/

extern unsigned pollnfds;

extern SIPpSocket  *sockets[SIPP_MAXFDS];

/************** Statistics display & User control *************/

static void sipp_sigusr1(int /* not used */)
{
    /* Smooth exit: do not place any new calls and exit */
    quitting += 10;
}

static void sipp_sigusr2(int /* not used */)
{
    if (!signalDump) {
        signalDump = true;
    }
}

/* ERROR() and the exit it makes are not safe in a signal handler, which
 * may have interrupted a malloc: the traffic loop acts on the timeout. */
static std::atomic<bool> timeout_fired{false};

void timeout_alarm(int /*param*/)
{
    timeout_fired = true;
}

/* Send loop & traffic generation*/

/* Only the main thread may tear down: traffic_thread() keeps using what
 * releaseGlobalAllocations() frees. A fatal error in any other thread
 * (pcap playback, rtpstream) hands its exit code to the main thread and
 * stops the thread that hit it. */
static std::thread::id main_thread;
static std::atomic<bool> exit_requested{false};
static int exit_request_rc;
/* From then on, SIGTERM and SIGINT only ask for the exit. */
static std::atomic<bool> traffic_running{false};

static void traffic_thread(int &rtp_errors, int &echo_errors)
{
    traffic_running = true;
    update_clock_tick();

    /* Arm the global timer if needed */
    if (global_timeout > 0) {
        /* In ms: alarm() would take whole seconds, and none at all
         * under one. */
        struct itimerval timer = {};
        timer.it_value.tv_sec = global_timeout / 1000;
        timer.it_value.tv_usec = (global_timeout % 1000) * 1000;
        signal(SIGALRM, timeout_alarm);
        setitimer(ITIMER_REAL, &timer, nullptr);
    }

    // Dump (to create file on disk) and showing screen at the beginning even if
    // the report period is not reached
    stattask::report();
    screentask::report(false);

    /* Restart the call rate, and its increase, with the traffic: the
     * setup since they started may be slow, and the calls the rate is
     * behind on would then all open at once. */
    if (creationMode == MODE_CLIENT || creationMode == MODE_MIXED) {
        CallGenerationTask::set_rate(rate);
    }
    last_rate_increase_time = clock_tick;

    while (1) {
        stop_oversized_traces();
        if (exit_requested) {
            if (exit_request_rc == EXIT_TEST_RES_UNKNOWN) {
                /* SIGTERM or SIGINT: the RTP checks still count. */
                rtp_errors = rtpstream_shutdown();
                echo_errors = main_scenario->stats->getRtpEchoErrors();
            }
            sipp_exit(exit_request_rc, rtp_errors, echo_errors);
        }
        scheduling_loops++;
        update_clock_tick();

        if (timeout_fired) {
            timeout_fired = false;
            if (timeout_error) {
                ERROR("%s timed out after '%.3lf' seconds", scenario_file, ((double)clock_tick / 1000LL));
            }
            quitting = 11;
            timeout_exit = true;
        }

        if (signalDump) {
            /* Screen dumping in a file */
            if (useScreenf == 1) {
                print_screens();
            } else {
                /* If the -trace_screen option has not been set, */
                /* create the file at this occasion              */
                rotate_screenf();
                print_screens();
            }

            if (dumpInRtt) {
                for (scenario* s : {main_scenario, rx_scenario, ooc_scenario}) {
                    if (s) {
                        s->stats->dumpDataRtt();
                    }
                }
            }

            signalDump = false;
        }

        while (sockets_pending_reset.begin() != sockets_pending_reset.end()) {
            /* Off the queue first: the reset may free the socket. */
            SIPpSocket *sock = *sockets_pending_reset.begin();
            sockets_pending_reset.erase(sockets_pending_reset.begin());
            sock->reset_connection();
        }

        if (!quitting && (main_scenario->stats->GetStat(CStat::CPT_C_IncomingCallCreated) + main_scenario->stats->GetStat(CStat::CPT_C_OutgoingCallCreated)) >= stop_after) {
            quitting = 1;
        }
        if (quitting) {
            /* Quitting and no more opened calls, close all */
            if ((quitting >= 11) || !main_scenario->stats->GetStat(CStat::CPT_C_CurrentCall)) {
                /* We can have calls that do not count towards our open-call count (e.g., dead calls). */
                abort_all_tasks();
                rtp_errors = rtpstream_shutdown();
                echo_errors = main_scenario->stats->getRtpEchoErrors();

                /* Reverse order shutdown, because deleting reorders the
                 * sockets list. */
                for (int i = pollnfds - 1; i >= 0; --i) {
                    sockets[i]->close();
                    if (sockets[i] == ctrl_socket) {
                        ctrl_socket = nullptr;
                    } else if (sockets[i] == stdin_socket) {
                        stdin_socket = nullptr;
                    }
                }

                screentask::report(true);
                stattask::report();
                return;
            }
        }

        update_clock_tick();

        call::reap_verify_commands();

        /* Schedule all pending calls and process their timers */
        task_list *running_tasks;
        if ((clock_tick - last_timer_cycle) > timer_resolution) {

            /* Just for the count. */
            running_tasks = get_running_tasks();
            last_running_calls = running_tasks->size();

            /* If we have expired paused calls, move them to the run queue. */
            last_woken_calls += expire_paused_tasks();

            last_paused_calls = paused_tasks_count();

            last_timer_cycle = clock_tick;

            grow_rtp_echo();
            /* the probe rows of what finished, so a reader follows them */
            rtpprobe_write_rows();
        }

        /* We should never get so busy with running calls that we can't
         * process some messages: a pass over the run queue ends after
         * max_sched_loops calls, or once it has run for
         * MAX_SCHED_MS_PER_CYCLE, however long each call takes. The next
         * pass starts at the head again, where the calls that resumed
         * meanwhile go, before the new calls that have not run yet. */
        int loops = max_sched_loops;
        unsigned long long pass_end = getmicroseconds() + MAX_SCHED_MS_PER_CYCLE * 1000ULL;

        /* Now we process calls that are on the run queue. */
        running_tasks = get_running_tasks();

        task_list::iterator iter = running_tasks->begin();
        while (iter != running_tasks->end()) {
            /* Step past the task first: running it may delete it. */
            task *t = *iter++;
            t->run();
            if (--loops <= 0 || !sockets_pending_reset.empty() ||
                    getmicroseconds() >= pass_end) {
                break;
            }
        }
        while (sockets_pending_reset.begin() != sockets_pending_reset.end()) {
            /* Off the queue first: the reset may free the socket. */
            SIPpSocket *sock = *sockets_pending_reset.begin();
            sockets_pending_reset.erase(sockets_pending_reset.begin());
            sock->reset_connection();
        }

        update_clock_tick();
        /* Receive incoming messages */
        SIPpSocket::pollset_process(running_tasks->empty());
    }
    assert(0);
}

/*************** RTP ECHO THREAD ***********************/
/* -rtp_echo: open calls per audio and video echo thread. On Linux, a
 * thread more of each comes every that many open calls, on another
 * socket SO_REUSEPORT shares the port with, the kernel spreading the
 * peers over them. */
#define RTP_ECHO_CALLS_PER_THREAD 500

struct rtp_echo_thread_t {
    pthread_t id;
    int sock;
    bool video;
};
static std::list<rtp_echo_thread_t> rtp_echo_threads;

static void rtp_echo_thread(void* param)
{
    std::vector<char> msg;
    msg.resize(media_bufsize);
    ssize_t nr, ns;
    sipp_socklen_t len;
    struct sockaddr_storage remote_rtp_addr;
    const rtp_echo_thread_t *self = (rtp_echo_thread_t *)param;
    int sock = self->sock;


    int                   rc;
    sigset_t              mask;
    sigfillset(&mask); /* Mask all allowed signals */
    rc = pthread_sigmask(SIG_BLOCK, &mask, nullptr);
    if (rc) {
        WARNING("pthread_sigmask returned %d", rc);
        return;
    }

    // timeout after 100ms, to enable graceful termination of the thread
    struct timeval tv = {0, 100000};
    if ((setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) ||
        (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0)) {
        WARNING("Cannot set socket timeout. error: %d", errno);
    }

    while (run_echo_thread.load(std::memory_order_relaxed)) {
        len = sizeof(remote_rtp_addr);
        nr = recvfrom(sock, msg.data(), media_bufsize, 0,
                      (sockaddr*)&remote_rtp_addr, &len);

        if (nr < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            WARNING("%s %i",
                    "Error on RTP echo reception - stopping echo - errno=",
                    errno);
            return;
        }
        if (!rtp_echo_state.load(std::memory_order_relaxed)) {
            continue;
        }
        ns = sendto(sock, msg.data(), nr, 0,
                    (sockaddr*)&remote_rtp_addr, len);

        if (ns != nr) {
            WARNING("%s %i",
                    "Error on RTP echo transmission - stopping echo - errno=",
                    errno);
            return;
        }

        if (!self->video) {
            rtp_pckts.fetch_add(1, std::memory_order_relaxed);
            rtp_bytes.fetch_add(ns, std::memory_order_relaxed);
        } else {
            /* packets on the second RTP stream */
            rtp2_pckts.fetch_add(1, std::memory_order_relaxed);
            rtp2_bytes.fetch_add(ns, std::memory_order_relaxed);
        }
    }
}

static void start_rtp_echo_thread(int sock, bool video)
{
    rtp_echo_threads.push_back({0, sock, video});
    rtp_echo_thread_t &t = rtp_echo_threads.back();
    errno = pthread_create(&t.id, nullptr, (void *(*)(void *))rtp_echo_thread, &t);
    if (errno) {
        ERROR_NO("Unable to create %sRTP echo thread", video ? "video " : "");
    }
}

#ifdef __linux__
/* Another socket on a -rtp_echo port, sharing it with SO_REUSEPORT. */
static int share_rtp_echo_port(int port)
{
    struct sockaddr_storage sa = media_sockaddr;
    if (sa.ss_family == AF_INET) {
        (_RCAST(struct sockaddr_in *, &sa))->sin_port = htons(port);
    } else {
        (_RCAST(struct sockaddr_in6 *, &sa))->sin6_port = htons(port);
    }
    int on = 1;
    int s = socket(sa.ss_family, SOCK_DGRAM, IPPROTO_UDP);
    if (s != -1 && (setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) ||
                    ::bind(s, (sockaddr *)&sa, socklen_from_addr(&sa)))) {
        ::close(s);
        s = -1;
    }
    return s;
}
#endif

/* Called from the traffic loop's timer cycle: what -rtp_echo needs for
 * the open calls. The threads stay until the end. */
static void grow_rtp_echo()
{
#ifdef __linux__
    static bool failed = false;
    if (rtp_echo_threads.empty() || failed) {
        return;
    }
    unsigned long long calls = main_scenario->stats->GetStat(CStat::CPT_C_CurrentCall);
    while (calls > rtp_echo_threads.size() / 2 * RTP_ECHO_CALLS_PER_THREAD) {
        int on = 1;
        /* The first sockets bound alone, so that no other process
         * shares the ports; from the second on, they let ours in. */
        if (rtp_echo_threads.size() == 2 &&
            (setsockopt(media_socket_audio, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) ||
             setsockopt(media_socket_video, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)))) {
            WARNING_NO("Unable to share the RTP echo ports");
            failed = true;
            return;
        }
        int audio = share_rtp_echo_port(media_port);
        int video = audio == -1 ? -1 : share_rtp_echo_port(media_port + 2);
        if (video == -1) {
            WARNING_NO("Unable to add an RTP echo socket on port %d", audio == -1 ? media_port : media_port + 2);
            if (audio != -1) {
                ::close(audio);
            }
            failed = true;
            return;
        }
        start_rtp_echo_thread(audio, false);
        start_rtp_echo_thread(video, true);
    }
#endif
}

/* If stdout is a TTY, wrap stdout in a call to PAGER (generally less(1)).
 * Returns a pid_t you'll have to pass to end_pager(). */
static pid_t begin_pager() {
    std::vector<std::string> pager_options = {
        "/usr/bin/pager",
        "/usr/bin/less",
        "/usr/bin/more"
    };
    char *argv[2] = {nullptr, nullptr};

    int stdout_fd = fileno(stdout);
    int read_write[2];
    int exec_status[2];
    pid_t ret;

    if (!isatty(stdout_fd)) {
        return 0;
    }

    /* Get pager first, so we can bail if it's not there. Prefer env */
    if (const char *ptr = getenv("PAGER")) {
        if (!ptr[0]) {
            return 0; /* blank PAGER */
        }
        pager_options.clear();
        pager_options.push_back(ptr);
    }

    /* Should use euidaccess(3) instead of access(), but that requires
     * _GNU_SOURCE */
    for (std::string &opt : pager_options) {
        if (access(opt.c_str(), X_OK) == 0) {
            argv[0] = &opt[0];
            break;
        }
    }

    /* Nothing found? Silently ignore */
    if (!argv[0]) {
        if (pager_options.size() == 1) {
            perror(pager_options[0].c_str()); /* env supplied PAGER not found */
        }
        return 0;
    }

    /* Set up pipes and fork */
    if (pipe(&read_write[0]) < 0) {
        perror("pipe");
        return 0;
    }
    /* The child writes to exec_status if it can't start the pager, which
     * closes it on exec. */
    if (pipe(exec_status) < 0) {
        perror("pipe");
        close(read_write[0]);
        close(read_write[1]);
        return 0;
    }
    if (fcntl(exec_status[1], F_SETFD, FD_CLOEXEC) < 0) {
        /* Without it the parent would wait for the pager to exit. */
        perror("fcntl");
        close(read_write[0]);
        close(read_write[1]);
        close(exec_status[0]);
        close(exec_status[1]);
        return 0;
    }
    if ((ret = fork()) < 0) {
        perror("fork");
        return 0;
    }

    /* Switch stdout FD in parent */
    if (ret != 0) {
        char failed;
        ssize_t n;
        close(exec_status[1]);
        do {
            n = read(exec_status[0], &failed, 1);
        } while (n < 0 && errno == EINTR);
        close(exec_status[0]);
        if (n > 0) {
            /* No pager: go on without it. */
            close(read_write[0]);
            close(read_write[1]);
            waitpid(ret, nullptr, 0);
            return 0;
        }
        fflush(stdout);
        close(stdout_fd);
        close(read_write[0]);
        if (dup2(read_write[1], stdout_fd) < 0) {
            perror("dup2");
        } else {
            close(read_write[1]);
        }
        return ret;
    }

    /* Switch stdin FD and start pager in child */
    if (setenv("LESS", "FRX", 1) < 0) {
        perror("setenv");
    }

    close(STDIN_FILENO);
    close(read_write[1]);
    close(exec_status[0]);
    if (dup2(read_write[0], STDIN_FILENO) < 0) {
        perror("dup2");
    } else {
        close(read_write[0]);
    }
    execve(argv[0], argv, environ);

    /* This was not supposed to happen. Missing binary? */
    perror("execve");
    if (write(exec_status[1], "", 1) < 0) {
        perror("write");
    }
    _exit(EXIT_FAILURE);
}

/* Make sure we flush and close, or the child won't get all the data (and know
 * when we're done). Wait for the child to exit first. */
void end_pager(pid_t pager) {
    fflush(stdout);
    fclose(stdout);
    while (pager != 0) {
        int wstatus;
        if (waitpid(pager, &wstatus, 0) == pager) {
            pager = 0;
        }
    }
}

/* Help screen */
static void help()
{
    int i, max;

    pid_t pager = begin_pager();

    printf
    ("\n"
     "Usage:\n"
     "\n"
     "  sipp remote_host[:remote_port] [options]\n"
     "  sipp\n"
     "\n"
     "  A remote_host name given without a port is looked up with DNS NAPTR\n"
     "  and SRV records first (RFC 3263), for the transport of -t.\n"
     "\n"
     "Example:\n"
     "\n"
     "   Launch the interactive startup wizard from an interactive terminal:\n"
     "     ./sipp\n"
     "   Run SIPp with embedded server (uas) scenario:\n"
     "     ./sipp -sn uas\n"
     "   On the same host, run SIPp with embedded client (uac) scenario:\n"
     "     ./sipp -sn uac 127.0.0.1\n"
     "\n"
     "  Available options:\n"
     "\n");

    /* We automatically generate the help messages based on the options array.
     * This should hopefully encourage people to write help text when they
     * introduce a new option and keep the code a bit cleaner. */
    max = sizeof(options_table) / sizeof(options_table[0]);
    for (i = 0; i < max; i++) {
        if (!options_table[i].help) {
            continue;
        }
        std::string formatted = wrap(options_table[i].help, 22, 77);
        if (options_table[i].type == SIPP_HELP_TEXT_HEADER) {
            printf("\n*** %s\n\n", formatted.c_str());
        } else {
            printf("   -%-16s: %s\n", options_table[i].option, formatted.c_str());
        }
    }

    printf
    (
        "\n\nSignal handling:\n"
        "\n"
        "   SIPp can be controlled using POSIX signals. The following signals\n"
        "   are handled:\n"
        "   USR1: Similar to pressing the 'q' key. It triggers a soft exit\n"
        "         of SIPp. No more new calls are placed and all ongoing calls\n"
        "         are finished before SIPp exits.\n"
        "         Example: kill -SIGUSR1 732\n"
        "   USR2: Triggers a dump of all statistics screens in\n"
        "         <scenario_name>_<pid>_screens.log file. Especially useful \n"
        "         in background mode to know what the current status is.\n"
        "         Example: kill -SIGUSR2 732\n"
        "\n"
        "Exit codes:\n"
        "\n"
        "   Upon exit (on fatal error or when the number of asked calls (-m\n"
        "   option) is reached, SIPp exits with one of the following exit\n"
        "   code:\n"
        "    0: All calls were successful\n"
        "    1: At least one call failed\n"
        "   97: Exit on internal command. Calls may have been processed\n"
        "   99: Normal exit without calls processed\n"
        "  253: RTP validation failure\n"
        "   -1: Fatal error\n"
        "   -2: Fatal error binding a socket\n");

    end_pager(pager);
}


static void help_stats()
{
    printf(
        "\n"
        "  The  -trace_stat option dumps all statistics in the\n"
        "  <scenario_name.csv> file. The dump starts with one header\n"
        "  line with all counters. All following lines are 'snapshots' of \n"
        "  statistics counter given the statistics report frequency\n"
        "  (-fd option). This file can be easily imported in any\n"
        "  spreadsheet application, like Excel.\n"
        "\n"
        "  In counter names, (P) means 'Periodic' - since last\n"
        "  statistic row and (C) means 'Cumulative' - since SIPp was\n"
        "  started.\n"
        "\n"
        "  Available statistics are:\n"
        "\n"
        "  - StartTime: \n"
        "    Date and time when the test has started.\n"
        "\n"
        "  - LastResetTime:\n"
        "    Date and time when periodic counters were last reset.\n"
        "\n"
        "  - CurrentTime:\n"
        "    Date and time of the statistic row.\n"
        "\n"
        "  - ElapsedTime:\n"
        "    Elapsed time.\n"
        "\n"
        "  - CallRate:\n"
        "    Call rate (calls per seconds).\n"
        "\n"
        "  - IncomingCall:\n"
        "    Number of incoming calls.\n"
        "\n"
        "  - OutgoingCall:\n"
        "    Number of outgoing calls.\n"
        "\n"
        "  - TotalCallCreated:\n"
        "    Number of calls created.\n"
        "\n"
        "  - CurrentCall:\n"
        "    Number of calls currently ongoing.\n"
        "\n"
        "  - SuccessfulCall:\n"
        "    Number of successful calls.\n"
        "\n"
        "  - FailedCall:\n"
        "    Number of failed calls (all reasons).\n"
        "\n"
        "  - FailedCannotSendMessage:\n"
        "    Number of failed calls because SIPp cannot send the\n"
        "    message (transport issue).\n"
        "\n"
        "  - FailedMaxUDPRetrans:\n"
        "    Number of failed calls because the maximum number of\n"
        "    UDP retransmission attempts has been reached.\n"
        "\n"
        "  - FailedUnexpectedMessage:\n"
        "    Number of failed calls because the SIP message received\n"
        "    is not expected in the scenario.\n"
        "\n"
        "  - FailedCallRejected:\n"
        "    Number of failed calls because of SIPp internal error.\n"
        "    (a scenario sync command is not recognized, a scenario\n"
        "    action failed or a scenario variable assignment failed).\n"
        "\n"
        "  - FailedCmdNotSent:\n"
        "    Number of failed calls because of inter-SIPp\n"
        "    communication error (a scenario sync command failed to\n"
        "    be sent).\n"
        "\n"
        "  - FailedRegexpDoesntMatch:\n"
        "    Number of failed calls because of regexp that doesn't\n"
        "    match (there might be several regexp that don't match\n"
        "    during the call but the counter is increased only by\n"
        "    one).\n"
        "\n"
        "  - FailedRegexpShouldntMatch:\n"
        "    Number of failed calls because of regexp that shouldn't\n"
        "    match but does (there might be several regexp that shouldn't match\n"
        "    during the call but the counter is increased only by\n"
        "    one).\n"
        "\n"
        "  - FailedRegexpHdrNotFound:\n"
        "    Number of failed calls because of regexp with 'hdr'\n"
        "    option but no matching header found.\n"
        "\n"
        "  - OutOfCallMsgs:\n"
        "    Number of SIP messages received that cannot be associated\n"
        "    to an existing call.\n"
        "\n"
        "  - AutoAnswered:\n"
        "    Number of unexpected specific messages received for new Call-ID.\n"
        "    The message has been automatically answered by a 200 OK\n"
        "    Currently, implemented for 'NOTIFY', 'INFO' and 'PING' messages.\n"
        "\n");
}

/************* exit handler *****************/

static void print_last_stats()
{
    interrupt = 1;
    if (sp) {
        sp->print_closing_stats();
    }
    /* Not on an option error: the trace files it writes to are only
     * opened once all the options are read and checked. */
    if (display_scenario) {
        stattask::report();
    }
}

static void freeInFiles()
{
    for (file_map::iterator file_it = inFiles.begin(); file_it != inFiles.end(); file_it++) {
        delete file_it->second;
    }
}

static void freeUserVarMap()
{
    for (int_vt_map::iterator vt_it = userVarMap.begin(); vt_it != userVarMap.end(); vt_it++) {
        vt_it->second->putTable();
        userVarMap[vt_it->first] = nullptr;
    }
}

/* Only flag it: the traces stop outside the handler, in
 * stop_oversized_traces(). */
static void manage_oversized_file(int signum)
{
    file_size_exceeded = 1;
}

static void releaseGlobalAllocations()
{
    delete main_scenario;
    delete rx_scenario;
    delete ooc_scenario;
    delete aa_scenario;
    free_default_messages();
    freeInFiles();
    freeUserVarMap();
    delete userVariables;
    delete globalVariables;
}

void sipp_exit(int rc, int rtp_errors, int echo_errors)
{
    unsigned long counter_value_failed = 0;
    unsigned long counter_value_success = 0;

    if (std::this_thread::get_id() != main_thread) {
        exit_request_rc = rc;
        exit_requested = true;
        pthread_exit(nullptr);
    }

    /* Some signals may be delivered twice during exit() execution,
       and we must prevent all this from being done twice */

    {
        static int already_exited = 0;
        if (already_exited) {
            return;
        }
        already_exited = 1;
    }

    /* Before the error file closes, and shown on stderr as the last
     * error: nothing else tells why the exit code is 253. */
    if (rc == EXIT_TEST_RES_UNKNOWN && (rtp_errors > 0 || echo_errors > 0)) {
        /* rtp_errors has bit id - 1 set for each pattern id that failed. */
        std::string failed;
        int patterns = 0;
        for (int id = 1; rtp_errors > 0 && id < 32; id++) {
            if (rtp_errors & (1 << (id - 1))) {
                failed += (patterns++ ? ", " : " ") + std::to_string(id);
            }
        }
        if (patterns) {
            failed = (patterns > 1 ? "patterns" : "pattern") + failed;
        }
        if (echo_errors > 0) {
            failed += patterns ? " and rtp_echo" : "rtp_echo";
        }
        WARNING("RTP check failed: %s", failed.c_str());
    }

    /* Whatever the way out: a signal, a fatal error, stop_now. */
    if (useScreenf == 1 && screen_lfi.fptr && sp && display_scenario) {
        print_screens();
    }

    screen_exit();
    print_last_stats();
    rtpprobe_report();
    print_errors();
    if (sp) {
        delete sp;
        sp = nullptr;
    }

    /* Close open files. */
    struct logfile_info** logfile_ptr;
    struct logfile_info* logfiles[] = {
        &screen_lfi, &calldebug_lfi, &message_lfi, &shortmessage_lfi, &log_lfi, &error_lfi, nullptr};
    for (logfile_ptr = logfiles; *logfile_ptr; ++logfile_ptr) {
        if ((*logfile_ptr)->fptr) {
            fclose((*logfile_ptr)->fptr);
            (*logfile_ptr)->fptr = nullptr;
        }
    }

    // Get failed calls counter value before releasing objects
    if (display_scenario) {
        counter_value_failed = display_scenario->stats->GetStat(CStat::CPT_C_FailedCall);
        counter_value_success = display_scenario->stats->GetStat(CStat::CPT_C_SuccessfulCall);
    } else if (rc == EXIT_TEST_RES_UNKNOWN) {
        /* No scenario, so no calls to judge a normal exit by. A fatal
         * error keeps its own code. */
        rc = EXIT_TEST_FAILED;
    }

    releaseGlobalAllocations();

    if (rc != EXIT_TEST_RES_UNKNOWN) {
        // Exit is not a normal exit. Just use the passed exit code.
        exit(rc);
    } else {
        // Normal exit: we need to determine if the calls were all
        // successful or not. In order to compute the return code, get
        // the counter of failed calls. If there is 0 failed calls,
        // then everything is OK!
        if ((rtp_errors > 0) || (echo_errors > 0))
        {
            exit(EXIT_RTPCHECK_FAILED);
        }
        else
        {
           if (counter_value_failed == 0) {
                if ((timeout_exit) && (counter_value_success < 1)) {
                    exit (EXIT_TEST_RES_INTERNAL);
                } else {
                    exit(EXIT_TEST_OK);
                }
            } else {
                exit(EXIT_TEST_FAILED);
            }
        }
    }
}

static void sipp_sighandler(int signum)
{
    /* Exiting here, in whatever the traffic loop was doing (a malloc,
     * say), corrupts the heap: the loop exits for us instead. */
    if (traffic_running) {
        if (!exit_requested) {
            exit_request_rc = EXIT_TEST_RES_UNKNOWN;
            exit_requested = true;
        }
        return;
    }
    sipp_exit(EXIT_TEST_RES_UNKNOWN, 0, 0);
}

static void sighandle_set()
{
    struct sigaction action_quit = {};
    struct sigaction action_file_size_exceeded = {};

    action_quit.sa_handler = sipp_sighandler;
    action_file_size_exceeded.sa_handler = manage_oversized_file;

    sigaction(SIGTERM, &action_quit, nullptr);
    sigaction(SIGINT, &action_quit, nullptr);
    sigaction(SIGXFSZ, &action_file_size_exceeded, nullptr);  // avoid core dump if the max file size is exceeded
}

static int create_socket(struct sockaddr_storage* media_sa, int try_port, bool last_attempt,
                         const char *type)
{
    int s = socket(media_sa->ss_family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == -1) {
        ERROR_NO("Unable to create the %s RTP socket", type);
    }

    if (media_sa->ss_family == AF_INET) {
        (_RCAST(struct sockaddr_in*, media_sa))->sin_port = htons(try_port);
    } else {
        (_RCAST(struct sockaddr_in6*, media_sa))->sin6_port = htons(try_port);
    }

    if (::bind(s, (sockaddr*)media_sa, socklen_from_addr(media_sa)) != 0) {
        if (last_attempt) {
            ERROR_NO("Unable to bind %s RTP socket (IP=%s, port=%d)", type, media_ip.c_str(), try_port);
        }
        ::close(s);
        return -1;
    }
    return s;
}

/**
 * Create and bind media_socket_audio, media_socket_video for RTP and
 * RCTP on try_port and try_port+2.
 *
 * Sets: media_socket_audio and media_socket_video.
 */
static int bind_rtp_sockets(struct sockaddr_storage* media_sa, int try_port, bool last_attempt)
{
    /* Create RTP sockets for audio and video. */
    media_socket_audio = create_socket(media_sa, try_port, last_attempt, "audio");
    if (media_socket_audio == -1) {
        return -1;
    }

    /* Create and bind the second/video socket to try_port+2 */
    /* (+1 is reserved for RTCP) */
    media_socket_video = create_socket(media_sa, try_port + 2, last_attempt, "video");
    if (media_socket_video == -1) {
        ::close(media_socket_audio);
        media_socket_audio = -1;
        return -1;
    }

    return 0;
}

/**
 * Set a bunch of globals and bind audio and video rtp sockets.
 *
 * Sets: media_ip, media_port, media_ip_is_ipv6, media_socket_audio,
 * media_socket_video.
 */
static void setup_media_sockets()
{
    struct addrinfo hints = {0,};
    struct addrinfo* local_addr;
    int try_counter = 0;
    int max_tries = (min_rtp_port < (max_rtp_port - 2)) ? 100 : 1;

    media_port = min_rtp_port;

    // [JLTAG]
    //
    // RTPCHECK functionality needs port binding to happen only when rtp echo is in use
    // However since the refactoring in commit "99e847e2a129b5e4c4ccfdd502f79a029929ceb9"
    // was done media_ip needs to be set unconditionally so I have moved the media_ip
    // strcpy() to happen outside of the if-block...
    //
    /* Defaults for media sockets */
    if (media_ip.empty()) {
        media_ip = local_ip;
    }

    // assert that an IPv6 'media_ip' is not surrounded by brackets?
    //
    hints.ai_flags  = AI_PASSIVE;
    hints.ai_family = PF_UNSPEC; /* use local_ip_is_ipv6 as hint? */

    /* Resolving local IP */
    if (getaddrinfo(media_ip.c_str(), nullptr, &hints, &local_addr) != 0) {
        ERROR("Unknown RTP address '%s'.\n"
              "Use 'sipp -h' for details",
              media_ip.c_str());
    }
    memcpy(&media_sockaddr, local_addr->ai_addr, socklen_from_addr(_RCAST(struct sockaddr_storage*, local_addr->ai_addr)));
    freeaddrinfo(local_addr);

    media_ip_is_ipv6 = (media_sockaddr.ss_family == AF_INET6);

    media_socket_audio = -1;
    media_socket_video = -1;

    if (rtp_echo_enabled) {
        for (try_counter = 1; try_counter <= max_tries; try_counter++) {
            const bool last_attempt = (
                try_counter == max_tries || media_port >= (max_rtp_port - 2));

            if (bind_rtp_sockets(&media_sockaddr, media_port, last_attempt) == 0) {
                break;
            }

            // Old RFC 3551 says:
            // > RTP data SHOULD be carried on an even UDP port number and
            // > the corresponding RTCP packets SHOULD be carried on the
            // > next higher (odd) port number.
            // So, try only even numbers.
            media_port += 2;
        }
    }
}

/* Seed the random number generator from a combination of
 * - Nanoseconds since epoch
 * - Process ID
 * - Hostname
 */
void randomseed(void)
{
    struct timespec ts;
    time_t          seed          = time(nullptr);
    char            hostname[256] = { 0 };
    pid_t           p             = getpid();
    int             index;

    // If the system clock can provide us with a nanosecond count, then
    // include that in the seed.
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        seed ^= ts.tv_nsec;
    }

    // The system clock might not have nanosecond resolution, and so we still
    // want to combine the seed with other values to avoid two
    // near-simultaneous launches getting the same random seed.

    if (p != 0) {
        // We don't XOR with the PID because if we launch twice successively
        // it's possible the PID increment could precisely counter the time
        // increment.
        seed *= p;
    }

    // Might truncate, or might leave 0s after the end.
    gethostname(hostname, 256);

    for (index = 0; index < 256; index++) {
        // Bitflip with successive bytes of the hostname. Once we get to the
        // 0s at the end it's a noop.
        seed ^= (static_cast<uint64_t>(hostname[index]) << (8 * (index % sizeof(seed))));
    }

    srand(seed);
}

/* Main */
int main(int argc, char *argv[])
{
#ifdef __GLIBC__
    /* glibc gives each thread that allocates its own arena, with 64 MB of
     * address space, up to 8 per CPU: hundreds for the playback threads.
     * They allocate little, and glibc's per-thread cache serves most of
     * it without an arena's lock: two arenas do, unless MALLOC_ARENA_MAX
     * says otherwise. */
    if (!getenv("MALLOC_ARENA_MAX")) {
        mallopt(M_ARENA_MAX, 2);
    }
#endif
    main_thread = std::this_thread::get_id();
    int argi = 0;
    bool                 slave_masterSet = false;
    int rtp_errors;
    int echo_errors;
    std::vector<std::string> wizard_args_storage;
    std::vector<char *> wizard_argv;

    rtp_errors = 0;
    echo_errors = 0;

    randomseed();

    if (should_launch_startup_wizard(argc)) {
        wizard_args_storage = launch_startup_wizard(argv[0]);
        if (wizard_args_storage.empty()) {
            exit(EXIT_OTHER);
        }

        wizard_argv.reserve(wizard_args_storage.size());
        for (std::string &value : wizard_args_storage) {
            wizard_argv.push_back(value.data());
        }

        argc = static_cast<int>(wizard_argv.size());
        argv = wizard_argv.data();
    } else if (argc < 2) {
        help();
        exit(EXIT_OTHER);
    }

    {
        /* Ignore the SIGPIPE signal */
        struct sigaction action_pipe;
        memset(&action_pipe, 0, sizeof(action_pipe));
        action_pipe.sa_handler=SIG_IGN;
        sigaction(SIGPIPE, &action_pipe, nullptr);

        /* The Window Size change Signal is also useless, and causes failures. */
#ifdef SIGWINCH
        sigaction(SIGWINCH, &action_pipe, nullptr);
#endif

        /* sig usr1 management */
        struct sigaction action_usr1;
        memset(&action_usr1, 0, sizeof(action_usr1));
        action_usr1.sa_handler = sipp_sigusr1;
        sigaction(SIGUSR1, &action_usr1, nullptr);

        /* sig usr2 management */
        struct sigaction action_usr2;
        memset(&action_usr2, 0, sizeof(action_usr2));
        action_usr2.sa_handler = sipp_sigusr2;
        sigaction(SIGUSR2, &action_usr2, nullptr);
    }

    pid = getpid();

    /* Initialize our global variable structure. */
    globalVariables = new AllocVariableTable(nullptr);
    userVariables = new AllocVariableTable(globalVariables);

    /* Command line parsing */
#define REQUIRE_ARG()                                                                         \
    if ((++argi) >= argc) {                                                                   \
        if (pass < 0) {                                                                       \
            break;                                                                            \
        }                                                                                     \
        ERROR("Missing argument for param '%s'.\nUse 'sipp -h' for details", argv[argi - 1]); \
    }
#define CHECK_PASS() if (option->pass != pass) { break; }

    /* Pass -1 skips what pass 0 fails on, and leaves the failure to it. */
    for (int pass = -1; pass <= 3; pass++) {
        for(argi = 1; argi < argc; argi++) {
            struct sipp_option *option = find_option(argv[argi]);
            if (!option) {
                if (pass < 0) {
                    continue;
                }
                if (argv[argi][0] != '-') {
                    if ((pass == 0) && !remote_host.empty()) {
                        ERROR("remote_host given multiple times on command-line (%s and %s)", remote_host.c_str(),
                              argv[argi]);
                    }
                    remote_host = argv[argi];
                    continue;
                }
                help();
                ERROR("Invalid argument: '%s'.\n"
                      "Use 'sipp -h' for details", argv[argi]);
            }

            switch(option->type) {
            case SIPP_OPTION_HELP:
                CHECK_PASS();
                if (argi + 1 < argc && !strcmp(argv[argi + 1], "stat")) {
                    help_stats();
                } else {
                    help();
                }
                exit(EXIT_OTHER);
            case SIPP_OPTION_VERSION:
                CHECK_PASS();
                printf("\n %s.\n\n",
                       /* SIPp v1.2.3-TLS-PCAP */
                       "SIPp " SIPP_VERSION "-TLS"
#ifdef USE_SCTP
                       "-SCTP"
#endif
#ifdef PCAPPLAY
                       "-PCAP"
#endif
#ifdef USE_LUA
                       "-LUA"
#endif
                );

                printf
                (" This program is free software; you can redistribute it and/or\n"
                 " modify it under the terms of the GNU General Public License as\n"
                 " published by the Free Software Foundation; either version 2 of\n"
                 " the License, or (at your option) any later version.\n"
                 "\n"
                 " This program is distributed in the hope that it will be useful,\n"
                 " but WITHOUT ANY WARRANTY; without even the implied warranty of\n"
                 " MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the\n"
                 " GNU General Public License for more details.\n"
                 "\n"
                 " You should have received a copy of the GNU General Public\n"
                 " License along with this program; if not, write to the\n"
                 " Free Software Foundation, Inc.,\n"
                 " 59 Temple Place, Suite 330, Boston, MA  02111-1307 USA\n"
                 "\n"
                 " Author: see source files.\n\n");
                exit(EXIT_OTHER);
            case SIPP_OPTION_INT:
                REQUIRE_ARG();
                CHECK_PASS();
                *((int*)option->data) = get_int(argv[argi], argv[argi-1]);
                break;
            case SIPP_OPTION_LONG:
                REQUIRE_ARG();
                CHECK_PASS();
                *((long*)option->data) = get_long(argv[argi], argv[argi-1]);
                break;
            case SIPP_OPTION_LONG_LONG:
                REQUIRE_ARG();
                CHECK_PASS();
                *((unsigned long long*)option->data) = get_long_long(argv[argi], argv[argi-1]);
                break;
            case SIPP_OPTION_TIME_SEC:
                REQUIRE_ARG();
                CHECK_PASS();
                *((long*)option->data) = get_time(argv[argi], argv[argi-1], 1000);
                break;
            case SIPP_OPTION_TIME_MS:
                REQUIRE_ARG();
                CHECK_PASS();
                *((int*)option->data) = get_time(argv[argi], argv[argi-1], 1);
                break;
            case SIPP_OPTION_TIME_MS_LONG:
                REQUIRE_ARG();
                CHECK_PASS();
                *((long*)option->data) = get_time(argv[argi], argv[argi-1], 1);
                break;
            case SIPP_OPTION_BOOL:
                REQUIRE_ARG();
                CHECK_PASS();
                *((bool*)option->data) = get_bool(argv[argi], argv[argi - 1]);
                break;
            case SIPP_OPTION_FLOAT:
                REQUIRE_ARG();
                CHECK_PASS();
                *((double*)option->data) = get_double(argv[argi], argv[argi - 1]);
                break;
            case SIPP_OPTION_RATE:
                REQUIRE_ARG();
                CHECK_PASS();
                *((double*)option->data) = get_double(argv[argi], argv[argi - 1]);
                rate_set = true;
                break;
            case SIPP_OPTION_STRING:
                REQUIRE_ARG();
                CHECK_PASS();
                *((char**)option->data) = argv[argi];
                break;
            case SIPP_OPTION_ARGI:
                REQUIRE_ARG();
                CHECK_PASS();
                *((int*)option->data) = argi;
                break;
            case SIPP_OPTION_INPUT_FILE: {
                REQUIRE_ARG();
                CHECK_PASS();
                FileContents *data = new FileContents(argv[argi]);
                char *name = argv[argi];
                if (strrchr(name, '/')) {
                    name = strrchr(name, '/') + 1;
                } else if (strrchr(name, '\\')) {
                    name = strrchr(name, '\\') + 1;
                }
                assert(name);
                inFiles[name] = data;
                /* By default, the first file is used for IP address input. */
                if (ip_file.empty()) {
                    ip_file = name;
                }
                if (default_file.empty()) {
                    default_file = name;
                }
            }
            break;
            case SIPP_OPTION_RX_INPUT_FILE:
            {
                REQUIRE_ARG();
                CHECK_PASS();
                FileContents *rxData = new FileContents(argv[argi]);
                char *name = argv[argi];
                if (strrchr(name, '/')) {
                    name = strrchr(name, '/') + 1;
                } else if (strrchr(name, '\\')) {
                    name = strrchr(name, '\\') + 1;
                }
                assert(name);
                inFiles[name] = rxData;
            }
            break;
            case SIPP_OPTION_INDEX_FILE:
                REQUIRE_ARG();
                REQUIRE_ARG();
                CHECK_PASS();
                {
                    char *fileName = argv[argi - 1];
                    char *endptr;
                    int field;

                    if (inFiles.find(fileName) == inFiles.end()) {
                        ERROR("Could not find file for -infindex: %s", argv[argi - 1]);
                    }

                    field = strtoul(argv[argi], &endptr, 0);
                    if (*endptr) {
                        ERROR("Invalid field specification for -infindex: %s", argv[argi]);
                    }

                    inFiles[fileName]->index(field);
                }
                break;
            case SIPP_OPTION_SETFLAG:
                CHECK_PASS();
                *((bool*)option->data) = true;
                break;
            case SIPP_OPTION_UNSETFLAG:
                CHECK_PASS();
                *((bool*)option->data) = false;
                break;
            case SIPP_OPTION_NO_DEFAULTS:
                CHECK_PASS();
                *((unsigned long*)option->data) = DEFAULT_BEHAVIOR_NONE;
                break;
            case SIPP_OPTION_TRANSPORT:
                REQUIRE_ARG();
                CHECK_PASS();

                if (strlen(argv[argi]) != 2 || !strchr("utslwx", argv[argi][0]) || !strchr("1ni", argv[argi][1])) {
                    ERROR("Invalid argument for -t param : '%s'.\n"
                          "Use 'sipp -h' for details",  argv[argi]);
                }

                switch(argv[argi][0]) {
                case 'u':
                    transport = T_UDP;
                    break;
                case 't':
                    transport = T_TCP;
                    break;
                case 's':
#ifdef USE_SCTP
                    transport = T_SCTP;
#else
                    ERROR("To use SCTP transport you must compile SIPp with lksctp");
#endif
                    break;
                case 'l':
                case 'x':
                    transport = argv[argi][0] == 'l' ? T_TLS : T_WSS;
                    if (TLS_init() != 1) {
                        printf("TLS initialization problem\n");
                        exit(-1);
                    }
                    break;
                case 'w':
                    transport = T_WS;
                    break;
                }
                switch(argv[argi][1]) {
                case '1':
                    multisocket = 0;
                    peripsocket = 0;
                    break;
                case 'n':
                    multisocket = 1;
                    peripsocket = 0;
                    break;
                case 'i':
                    multisocket = 1;
                    peripsocket = 1;
                    break;
                }

                if (peripsocket && transport != T_UDP) {
                    ERROR("You can only use a perip socket with UDP!");
                }
                break;
            case SIPP_OPTION_NEED_SCTP:
                CHECK_PASS();
                ERROR("SCTP support is required for the %s option.", argv[argi]);
                break;
            case SIPP_OPTION_MAX_SOCKET:
                REQUIRE_ARG();
                CHECK_PASS();
                max_multi_socket = get_long(argv[argi], argv[argi - 1]);
                break;
            case SIPP_OPTION_CSEQ:
                REQUIRE_ARG();
                CHECK_PASS();
                base_cseq = get_long(argv[argi], argv[argi - 1]);
                base_cseq--;
                break;
            case SIPP_OPTION_IP: {
                int dummy_port;
                REQUIRE_ARG();
                CHECK_PASS();

                *(std::string *)option->data = get_host_and_port(argv[argi], &dummy_port);
            }
            break;
            case SIPP_OPTION_LIMIT:
                REQUIRE_ARG();
                CHECK_PASS();
                if (users >= 0) {
                    ERROR("Can not set open call limit (-l) when -users is specified.");
                }
                open_calls_allowed = get_long(argv[argi], argv[argi - 1]);
                open_calls_user_setting = 1;
                break;
            case SIPP_OPTION_USERS:
                REQUIRE_ARG();
                CHECK_PASS();
                users = open_calls_allowed = get_long(argv[argi], argv[argi - 1]);
                open_calls_user_setting = 1;
                break;
            case SIPP_OPTION_KEY:
                REQUIRE_ARG();
                REQUIRE_ARG();
                CHECK_PASS();

                generic[argv[argi - 1]] = argv[argi];
                break;
            case SIPP_OPTION_VAR:
                REQUIRE_ARG();
                REQUIRE_ARG();
                CHECK_PASS();

                {
                    int varId = globalVariables->find(argv[argi  - 1], false);
                    if (varId == -1) {
                        globalVariables->dump();
                        ERROR("Can not set the global variable %s, because it does not exist.", argv[argi - 1]);
                    }
                    globalVariables->getVar(varId)->setString(argv[argi]);
                }
                break;
            case SIPP_OPTION_3PCC:
                if (slave_masterSet) {
                    ERROR("-3PCC option is not compatible with -master/-primary and -slave/-secondary options");
                }
                if (extendedTwinSippMode) {
                    ERROR("-3pcc and -slave_cfg/-secondary_cfg options are not compatible");
                }
                REQUIRE_ARG();
                CHECK_PASS();
                twinSippMode = true;
                twinSippHost = get_host_and_port(argv[argi], &twinSippPort);
                break;
            case SIPP_OPTION_SCENARIO:
                REQUIRE_ARG();
                CHECK_PASS();
                if (main_scenario) {
                    ERROR("Only one scenario may be given: -sf and -sn can't be combined or repeated");
                } else if (!strcmp(option->option, "sf")) {
                    main_scenario = new scenario(argv[argi], 0);
                } else if (!strcmp(option->option, "sn")) {
                    int i = find_scenario(argv[argi]);
                    main_scenario = new scenario(0, i);
                    main_scenario->setFileName(argv[argi]);
                } else if (!strcmp(option->option, "sd")) {
                    int i = find_scenario(argv[argi]);
                    fprintf(stdout, "%s", default_scenario[i]);
                    exit(EXIT_OTHER);
                } else {
                    ERROR("Internal error, I don't recognize %s as a scenario option", argv[argi - 1]);
                }
                break;
            case SIPP_OPTION_RX_SCENARIO:
                REQUIRE_ARG();
                CHECK_PASS();
                creationMode = MODE_MIXED;
                if (!strcmp(option->option, "rxsf")) {
                    rx_scenario = new scenario(argv[argi], 0);
                } else if (!strcmp(option->option, "rxsn")) {
                    int i = find_scenario(argv[argi]);
                    rx_scenario = new scenario(0, i);
                    rx_scenario->setFileName(argv[argi]);
                } else {
                    ERROR("Internal error, I don't recognize %s as a scenario option\n", argv[argi - 1]);
                }
                break;
            case SIPP_OPTION_OOC_SCENARIO:
                REQUIRE_ARG();
                CHECK_PASS();
                if (!strcmp(option->option, "oocsf")) {
                    ooc_scenario = new scenario(argv[argi], 0);
                } else if (!strcmp(option->option, "oocsn")) {
                    int i = find_scenario(argv[argi]);
                    ooc_scenario = new scenario(0, i);
                    ooc_scenario->setFileName(argv[argi]);
                } else {
                    ERROR("Internal error, I don't recognize %s as a scenario option", argv[argi - 1]);
                }
                break;
            case SIPP_OPTION_SLAVE_CFG:
                REQUIRE_ARG();
                CHECK_PASS();
                if (twinSippMode) {
                    ERROR("-slave_cfg/-secondary_cfg and -3pcc options are not compatible");
                }
                extendedTwinSippMode = true;
                slave_cfg_file = argv[argi];
                parse_slave_cfg();
                break;
            case SIPP_OPTION_3PCC_EXTENDED:
                REQUIRE_ARG();
                CHECK_PASS();
                if (slave_masterSet) {
                    ERROR("-slave/-secondary and -master/-primary options are not compatible");
                }
                if (twinSippMode) {
                    ERROR("-master/-primary and -slave/-secondary options are not compatible with -3PCC option");
                }
                *(std::optional<std::string> *)option->data = std::string(argv[argi]);
                slave_masterSet = true;
                break;
            case SIPP_OPTION_RSA: {
                REQUIRE_ARG();
                CHECK_PASS();
                int   remote_s_p = DEFAULT_PORT;
                int   temp_remote_s_p;

                temp_remote_s_p = 0;
                const std::string remote_s_address = get_host_and_port(argv[argi], &temp_remote_s_p);
                if (temp_remote_s_p != 0) {
                    remote_s_p = temp_remote_s_p;
                }

                printf("Resolving remote sending address %s...\n", remote_s_address.c_str());

                /* FIXME: add DNS SRV support using liburli? */
                if (gai_getsockaddr(&remote_sending_sockaddr, remote_s_address.c_str(), remote_s_p, AI_PASSIVE,
                                    AF_UNSPEC, local_ip.empty() ? AF_UNSPEC : gai_family(local_ip.c_str())) != 0) {
                    ERROR("Unknown remote host '%s'.\n"
                          "Use 'sipp -h' for details",
                          remote_s_address.c_str());
                }

                use_remote_sending_addr = 1;
                break;
            }
            case SIPP_OPTION_RTCHECK:
                REQUIRE_ARG();
                CHECK_PASS();
                if (!strcmp(argv[argi], "full")) {
                    *((int*)option->data) = RTCHECK_FULL;
                } else if (!strcmp(argv[argi], "loose")) {
                    *((int*)option->data) = RTCHECK_LOOSE;
                } else {
                    ERROR("Unknown retransmission detection method: %s", argv[argi]);
                }
                break;
            case SIPP_OPTION_TDMMAP: {
                REQUIRE_ARG();
                CHECK_PASS();
                int i1, i2, i3, i4, i5, i6, i7;

                if (sscanf(argv[argi], "{%d-%d}{%d}{%d-%d}{%d-%d}", &i1, &i2, &i3, &i4, &i5, &i6, &i7) == 7) {
                    use_tdmmap = true;
                    tdm_map_a = i2 - i1;
                    tdm_map_x = i1;
                    tdm_map_h = i3;
                    tdm_map_b = i5 - i4;
                    tdm_map_y = i4;
                    tdm_map_c = i7 - i6;
                    tdm_map_z = i6;
                } else {
                    ERROR("Parameter -tdmmap must be of form {%%d-%%d}{%%d}{%%d-%%d}{%%d-%%d}");
                }
                break;
            }
            case SIPP_OPTION_DEFAULTS: {
                unsigned long *ptr = (unsigned long*)option->data;
                char *token;

                REQUIRE_ARG();
                CHECK_PASS();

                *ptr = 0;

                token = argv[argi];
                while ((token = strtok(token, ","))) {
                    if (!strcmp(token, "none")) {
                        *ptr = 0;
                    } else {
                        unsigned long mask = 0;
                        int mode = 1;
                        char *p = token;
                        if (token[0] == '+') {
                            mode = 1;
                            p++;
                        } else if (token[0] == '-') {
                            mode = -1;
                            p++;
                        }
                        if (!strcmp(p, "all")) {
                            mask = DEFAULT_BEHAVIOR_ALL;
                        } else if (!strcmp(p, "bye")) {
                            mask = DEFAULT_BEHAVIOR_BYE;
                        } else if (!strcmp(p, "abortunexp")) {
                            mask = DEFAULT_BEHAVIOR_ABORTUNEXP;
                        } else if (!strcmp(p, "pingreply")) {
                            mask = DEFAULT_BEHAVIOR_PINGREPLY;
                        } else if (!strcmp(p, "cseq")) {
                            mask = DEFAULT_BEHAVIOR_BADCSEQ;
                        } else {
                            ERROR("Unknown default behavior: '%s'", token);
                        }
                        switch(mode) {
                        case 0:
                            *ptr = mask;
                            break;
                        case 1:
                            *ptr |= mask;
                            break;
                        case -1:
                            *ptr &= ~mask;
                            break;
                        default:
                            assert(0);
                        }
                    }
                    token = nullptr;
                }
                break;
            }
            case SIPP_OPTION_LFNAME: {
                REQUIRE_ARG();
                CHECK_PASS();
                struct logfile_info* lfi = (struct logfile_info*)option->data;
                lfi->fixedname = true;
                lfi->file_name = argv[argi];
            }
            break;
            case SIPP_OPTION_LFOVERWRITE:
                REQUIRE_ARG();
                CHECK_PASS();
                ((struct logfile_info*)option->data)->overwrite = get_bool(argv[argi], argv[argi - 1]);
                break;
            case SIPP_OPTION_PLUGIN: {
                int ret;

                REQUIRE_ARG();
                CHECK_PASS();

                void* handle = dlopen(argv[argi], RTLD_NOW);
                if (!handle) {
                    ERROR("Could not open plugin %s: %s", argv[argi], dlerror());
                }

                int (*init)();
                void* funcptr = dlsym(handle, "init");
                /* http://stackoverflow.com/questions/1096341/function-pointers-casting-in-c */
                *reinterpret_cast<void**>(&init) = funcptr; // yuck

                const char* error;
                if ((error = dlerror())) {
                    ERROR("Could not locate init function in %s: %s", argv[argi], error);
                }

                ret = init();
                if (ret != 0) {
                    ERROR("Plugin %s initialization failed.", argv[argi]);
                }
            }
            break;
            default:
                ERROR("Internal error: I don't recognize the option type for %s", argv[argi]);
            }
        }
    }

    if (call_id_mode_string && !parse_call_id_mode(call_id_mode_string, &call_id_mode)) {
        ERROR("Unknown Call-ID mode '%s'. Use default, format, legacy, uuid, uuid-compact, uuidcompact, uuid32, random, random-hex, timestamp, or time.", call_id_mode_string);
    }

    if (argiLuaFile) {
        lua_script_load(argv[argiLuaFile]);
    }

    /* generate random ssrc: on a shared port, one that is not a peer SIPp's */
    if (random_base_ssrc || rtp_shared_port) {
        global_ssrc_id = rand();
    } else {
        global_ssrc_id = 0xCA110000;
    }

    if ((extendedTwinSippMode && !slave_masterSet) || (!extendedTwinSippMode && slave_masterSet)) {
        ERROR("-slave_cfg/-secondary_cfg option must be used with -slave/-secondary or -master/-primary option");
    }

    if (stop_after_csv) {
        if (default_file.empty()) {
            ERROR("-m_csv needs an -inf file");
        }
        if (stop_after != 0xffffffff) {
            ERROR("-m and -m_csv are mutually exclusive");
        }
        stop_after = inFiles[default_file]->numLines();
    }

    if (peripsocket) {
        if (ip_file.empty()) {
            ERROR("You must use the -inf option when using -t ui.\n"
                  "Use 'sipp -h' for details");
        }
    }

    if (ringbuffer_size && max_log_size) {
        ERROR("Ring Buffer options and maximum log size are mutually exclusive.");
    }

    if (global_lost) {
        lose_packets = 1;
    }

    /* If no scenario was selected, choose the uac one */
    if (!main_scenario) {
        int i = find_scenario("uac");
        main_scenario = new scenario(0, i);
        main_scenario->setFileName("uac");
    }
    scenario_file = main_scenario->getFileName().c_str();

    if (useLogf == 1) {
        rotate_logfile();
    }

    if (useMessagef == 1) {
        rotate_messagef();
    }

    if (useShortMessagef == 1) {
        rotate_shortmessagef();
    }

    if (useCallDebugf) {
        rotate_calldebugf();
    }

    if (useScreenf == 1) {
        rotate_screenf();
    }

    // TODO: finish the -trace_timeout option implementation

    /* if (useTimeoutf == 1) {
       char L_file_name [MAX_PATH];
       sprintf(L_file_name, "%s_%d_timeout.log", scenario_file, getpid());
       timeoutf = fopen(L_file_name, "w");
       if (!timeoutf) {
         ERROR("Unable to create '%s'", L_file_name);
       }
     } */

    if (useCountf == 1) {
        std::string L_file_name = std::string(scenario_file) + "_" + std::to_string(getpid()) + "_counts.csv";
        countf = fopen(L_file_name.c_str(), "w");
        if (!countf) {
            ERROR("Unable to create '%s'", L_file_name.c_str());
        }
        print_count_file(countf, 1);
    }

    if (useErrorCodesf == 1) {
        std::string L_file_name = std::string(scenario_file) + "_" + std::to_string(getpid()) + "_error_codes.csv";
        codesf = fopen(L_file_name.c_str(), "w");
        if (!codesf) {
            ERROR("Unable to create '%s'", L_file_name.c_str());
        }
    }


    /* 0 turns window rows off; a sub-100 ms window is more rows than a
     * probe's 50 packets a second can fill */
    if (rtp_rtt_interval != LONG_MIN && rtp_rtt_interval != 0 &&
        (rtp_rtt_interval < 100 || rtp_rtt_interval > 3600000)) {
        ERROR("-rtp_rtt_interval must be 0 or 100 to 3600000 ms, not %ld", rtp_rtt_interval);
    }

    if (dumpInRtt == 1) {
        /* A file for each scenario, named after it as its statistics
         * are: the rtd names it writes are the scenario's own. */
        for (scenario* s : {main_scenario, rx_scenario, ooc_scenario}) {
            if (s) {
                s->stats->initRtt(s->getFileName().c_str(), ".csv",
                                  report_freq_dumpRtt);
            }
        }
    }

    if (rate_increase_freq == 0) {
        rate_increase_freq = report_freq_dumpLog;
    }

    if (periodic_rtd) {
        WARNING("-periodic_rtd is deprecated and ignored: the statistics file "
                "has periodic (P) and cumulative (C) repartition columns");
    }

    /*
    if (!ooc_scenario) {
      ooc_scenario = new scenario(0, find_scenario("ooc_default"));
      ooc_scenario->stats->setFileName((char*)"ooc_default", (char*)".csv");
    }
    */
    display_scenario = main_scenario;
    aa_scenario = new scenario(0, find_scenario("ooc_dummy"));
    aa_scenario->stats->setFileName("ooc_dummy", ".csv");

    init_default_messages();
    for (int i = 1; i <= users; i++) {
        freeUsers.push_back(i);
        userVarMap[i] = new VariableTable(userVariables);
    }

    if (argiFileName) {
        main_scenario->stats->setFileName(argv[argiFileName]);
    }

    // setup option form cmd line
    call::maxDynamicId   = maxDynamicId;
    call::startDynamicId = startDynamicId;
    call::dynamicId      = startDynamicId;
    call::stepDynamicId  = stepDynamicId;


    /* Now Initialize the scenarios. */
    main_scenario->runInit();
    if (ooc_scenario) {
        ooc_scenario->runInit();
    }
    if (rx_scenario) {
        rx_scenario->runInit();
    }

    /* In which mode the tool is launched ? */
    main_scenario->computeSippMode();
    if (ooc_scenario && sendMode == MODE_SERVER) {
        ERROR("SIPp cannot use out-of-call scenarios when running in server mode");
    }

    /* After the mode: only a client may go without a certificate. */
    if (TRANSPORT_IS_TLS(transport) && (TLS_init_context() != TLS_INIT_NORMAL)) {
        ERROR("FI_init_ssl_context() failed");
    }


    sp = new ScreenPrinter();
    if (!sp->M_headless)
    {
        screen_init();
    }

    sighandle_set();

    /* checking if we need to launch the tool in background mode */
    if (backgroundMode == true) {
        pid_t l_pid;
        switch (l_pid = fork()) {
        case -1:
            // error when forking !
            ERROR_NO("Forking error");
            exit(EXIT_FATAL_ERROR);
        case 0:
            // child process - poursuing the execution
            // close all of our file descriptors
        {
            int nullfd = open("/dev/null", O_RDWR);

            dup2(nullfd, fileno(stdin));
            dup2(nullfd, fileno(stdout));
            dup2(nullfd, fileno(stderr));

            close(nullfd);
        }
        break;
        default:
            // parent process - killing the parent - the child get the parent pid
            printf("Background mode - PID=[%ld]\n", (long) l_pid);
            exit(EXIT_OTHER);
        }
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(sleeptime));

    /* Create the statistics reporting task. */
    stattask::initialize();
    /* Create the screen update task. */
    screentask::initialize();
    /* Create the rate increase task. */
    ratetask::initialize();
    /* Create a watchdog task. */
    if (watchdog_interval) {
        new watchdog(watchdog_interval, watchdog_reset, watchdog_major_threshold, watchdog_major_maxtriggers, watchdog_minor_threshold, watchdog_minor_maxtriggers);
    }

    /* Setting the rate and its dependent params (open_calls_allowed) */
    /* If we are a client, then create the task to open new calls. */
    if (creationMode == MODE_CLIENT || creationMode == MODE_MIXED) {
        CallGenerationTask::initialize();
        CallGenerationTask::set_rate(rate);
    }

    // Raise the soft limit on the number of open files to the hard
    // limit, then error out if it does not allow us to open the
    // required number of signalling channels, and warn if it may not
    // allow enough media channels. This runs after set_rate(), which
    // sets open_calls_allowed from the rate.
    if (!skip_rlimit) {
        struct rlimit rlimit;
        unsigned max_sockets_needed = multisocket ? max_multi_socket : 1;

        if (getrlimit(RLIMIT_NOFILE, &rlimit) < 0) {
            ERROR_NO("getrlimit error");
        }

        if (rlimit.rlim_cur < rlimit.rlim_max) {
            struct rlimit raised = rlimit;
            raised.rlim_cur = rlimit.rlim_max;
#ifdef __APPLE__
            // macOS refuses a soft limit above OPEN_MAX.
            raised.rlim_cur = std::min<rlim_t>(raised.rlim_cur, OPEN_MAX);
#endif
            if (raised.rlim_cur > rlimit.rlim_cur && setrlimit(RLIMIT_NOFILE, &raised) == 0) {
                rlimit = raised;
            }
        }

        if (max_sockets_needed > rlimit.rlim_cur) {
            ERROR("Maximum number of open sockets (%d) should be less than the maximum number "
                  "of open files (%lu). Tune this with the `ulimit` command or the -max_socket "
                  "option",
                  max_sockets_needed, (unsigned long)rlimit.rlim_cur);
        }

        // An rtp_stream takes two sockets per call, RTP and RTCP.
        if (!rtp_shared_port && (2 * open_calls_allowed + max_sockets_needed) > rlimit.rlim_cur) {
            WARNING("Maximum number of open sockets (%d) plus two per open call (%d) "
                    "should be less than the maximum number of open files (%lu) to "
                    "allow for media support. Tune this with the `ulimit` command, "
                    "the -l option or the -max_socket option",
                    max_sockets_needed, open_calls_allowed, (unsigned long)rlimit.rlim_cur);
        }
    }

    open_connections();

    /* Always create and Bind RTP socket */
    /* to avoid ICMP errors from us. */
    setup_media_sockets();

    /* Creating the remote control socket thread */
    setup_ctrl_socket();

    if (!nostdin) {
        setup_stdin_socket();
    }

    if (rtp_echo_enabled && media_socket_audio > 0 && media_socket_video > 0) {
        start_rtp_echo_thread(media_socket_audio, false);
        start_rtp_echo_thread(media_socket_video, true);
    }

    traffic_thread(rtp_errors, echo_errors);

    /* Cancel and join other threads. */
    run_echo_thread.store(false, std::memory_order_relaxed);
    for (const rtp_echo_thread_t &t : rtp_echo_threads) {
        pthread_join(t.id, nullptr);
    }

    sipp_exit(EXIT_TEST_RES_UNKNOWN, rtp_errors, echo_errors); // MAIN EXIT PATH HERE...);
}
