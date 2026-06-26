#pragma once

#include <iostream>
#include <string>
#include <fstream>
#include <vector>
#include <sstream>
#include <stdexcept>
#include <ctime>
#include <iomanip>
#include <algorithm>
#include <map>

using namespace std;

// ─────────────────────────────────────────────
//  Constants
// ─────────────────────────────────────────────
const string VERSION        = "2.0.0";
const string LOG_FILE       = "firewall.log";
const string DEFAULT_RESULT = "result.dat";

// ─────────────────────────────────────────────
//  Data Structures
// ─────────────────────────────────────────────

/**
 * @brief Stores a single firewall rule.
 * Format: <RuleNum> <SRC|DST|PRO> <Value> <ALLOW|DENY>
 */
struct Rule {
    int    num;         ///< Rule number (1-based)
    string applied;     ///< SRC | DST | PRO
    string value;       ///< IP address (with optional range) or protocol
    string decision;    ///< ALLOW | DENY
};

/**
 * @brief Stores a single captured traffic packet.
 */
struct Packet {
    string source_ip;        ///< Source IP address
    string destination_ip;   ///< Destination IP address
    string protocol;         ///< TCP | UDP | ICMP
    string data;             ///< Hex payload
    int    rule_num;         ///< Rule number applied (-1 = default deny)
    string decision;         ///< ALLOW | DENY
};

/**
 * @brief Aggregated statistics after processing all packets.
 */
struct Stats {
    int total   = 0;
    int allowed = 0;
    int denied  = 0;
    map<int, int> rule_hit_count;  ///< rule_num -> times triggered
};

// ─────────────────────────────────────────────
//  UI Helpers
// ─────────────────────────────────────────────
void pause_prompt();
void clear_screen();
void print_header(const string& title);
void print_success(const string& msg);
void print_error(const string& msg);
void print_info(const string& msg);
string read_line(const string& prompt);

// ─────────────────────────────────────────────
//  Logging
// ─────────────────────────────────────────────
void log_event(const string& message);

// ─────────────────────────────────────────────
//  IP Utilities
// ─────────────────────────────────────────────
vector<string> split_ip(const string& ip, char delim = '.');
bool           octet_in_range(const string& octet, const string& rule_octet);
bool           ip_matches(const string& packet_ip, const string& rule_value);

// ─────────────────────────────────────────────
//  Rule & Traffic I/O
// ─────────────────────────────────────────────
vector<Rule>   load_rules(const string& filepath);
void           validate_rules(const vector<Rule>& rules);
void           save_rules(const vector<Rule>& rules, const string& filepath);
vector<Packet> load_traffic(const string& filepath);

// ─────────────────────────────────────────────
//  Core Firewall Logic
// ─────────────────────────────────────────────
void  apply_rules(const vector<Rule>& rules, vector<Packet>& packets);
Stats compute_stats(const vector<Packet>& packets);

// ─────────────────────────────────────────────
//  Output
// ─────────────────────────────────────────────
void save_results(const vector<Packet>& packets, const string& filepath = DEFAULT_RESULT);
void display_results(const vector<Packet>& packets);
void display_stats(const Stats& stats);
void display_rules(const vector<Rule>& rules);

// ─────────────────────────────────────────────
//  Rule Management
// ─────────────────────────────────────────────
void add_rule(vector<Rule>& rules, const string& filepath);
void remove_rule(vector<Rule>& rules, const string& filepath);
void edit_rule(vector<Rule>& rules, const string& filepath);

// ─────────────────────────────────────────────
//  CLI Menu
// ─────────────────────────────────────────────
void run_menu(const string& rules_file, const string& traffic_file);
