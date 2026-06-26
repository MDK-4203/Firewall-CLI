#include "Functions.h"

// ─────────────────────────────────────────────
//  UI Helpers
// ─────────────────────────────────────────────

/**
 * @brief Flushes leftover input then waits for the user to press Enter.
 *        Safe to call after both cin>> and getline inputs.
 */
void pause_prompt()
{
    cout << "\n  Press Enter to return to menu...";
    cin.ignore(1000, '\n');
    cin.get();
}

/** @brief Clears the console screen cross-platform. */
void clear_screen()
{
#ifdef _WIN32
    system("cls");
#else
    system("clear");
#endif
}

/** @brief Prints a centered section header. */
void print_header(const string& title)
{
    const int width = 55;
    cout << "\n" << string(width, '=') << "\n";
    int padding = (width - (int)title.length()) / 2;
    if (padding < 0) padding = 0;
    cout << string(padding, ' ') << title << "\n";
    cout << string(width, '=') << "\n\n";
}

/** @brief Prints a green-style success message. */
void print_success(const string& msg) { cout << "\n  [+] " << msg << "\n"; }

/** @brief Prints an error message. */
void print_error(const string& msg)   { cout << "\n  [!] " << msg << "\n"; }

/** @brief Prints an info message. */
void print_info(const string& msg)    { cout << "\n  [*] " << msg << "\n"; }

/**
 * @brief Reads a full line from stdin, handles spaces in paths.
 *        Flushes any leftover newline before reading.
 *
 * @param prompt  Text to display before reading input.
 * @return The full line entered by the user (trimmed of leading/trailing spaces).
 */
string read_line(const string& prompt)
{
    cout << prompt;
    // Flush any leftover newline from a previous cin >>
    if (cin.peek() == '\n') cin.ignore();
    string line;
    getline(cin, line);
    // Trim leading and trailing whitespace
    size_t start = line.find_first_not_of(" \t\r\n");
    size_t end   = line.find_last_not_of(" \t\r\n");
    return (start == string::npos) ? "" : line.substr(start, end - start + 1);
}

// ─────────────────────────────────────────────
//  Logging
// ─────────────────────────────────────────────

/**
 * @brief Appends a timestamped message to the log file.
 * @param message The message to log.
 */
void log_event(const string& message)
{
    ofstream log(LOG_FILE, ios::app);
    if (!log) return;

    time_t now = time(nullptr);
    char   buf[20];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", localtime(&now));
    log << "[" << buf << "] " << message << "\n";
}

// ─────────────────────────────────────────────
//  IP Utilities
// ─────────────────────────────────────────────

/**
 * @brief Splits a string by a delimiter character.
 */
vector<string> split_ip(const string& ip, char delim)
{
    vector<string> parts;
    stringstream   ss(ip);
    string         token;
    while (getline(ss, token, delim))
        parts.push_back(token);
    return parts;
}

/**
 * @brief Checks whether a packet octet satisfies a rule octet (exact or range).
 *
 * Supports plain values ("192") and ranges ("1-10").
 *
 * @param octet      Octet from the packet (e.g. "5").
 * @param rule_octet Octet from the rule  (e.g. "1-10" or "192").
 */
bool octet_in_range(const string& octet, const string& rule_octet)
{
    size_t dash = rule_octet.find('-');
    if (dash == string::npos)
        return octet == rule_octet;  // Exact match

    try {
        int val  = stoi(octet);
        int low  = stoi(rule_octet.substr(0, dash));
        int high = stoi(rule_octet.substr(dash + 1));
        return val >= low && val <= high;
    } catch (const invalid_argument& e) {
        cerr << "  [!] IP Range Error: Cannot parse octet range \""
             << rule_octet << "\": " << e.what() << "\n";
        return false;
    } catch (const out_of_range& e) {
        cerr << "  [!] IP Range Error: Octet value out of bounds in \""
             << rule_octet << "\": " << e.what() << "\n";
        return false;
    }
}

/**
 * @brief Checks whether a packet IP matches a rule IP (supports per-octet ranges).
 *
 * @param packet_ip  IP from the packet (e.g. "192.168.5.1").
 * @param rule_value IP from the rule   (e.g. "192.168.1-10.1").
 * @return true if all four octets satisfy the rule.
 */
bool ip_matches(const string& packet_ip, const string& rule_value)
{
    vector<string> p_octets = split_ip(packet_ip, '.');
    vector<string> r_octets = split_ip(rule_value, '.');

    // Both must be valid IPv4 (4 octets)
    if (p_octets.size() != 4 || r_octets.size() != 4) return false;

    for (int i = 0; i < 4; i++) {
        if (!octet_in_range(p_octets[i], r_octets[i]))
            return false;
    }
    return true;
}

// ─────────────────────────────────────────────
//  Rule Loading & Validation
// ─────────────────────────────────────────────

/**
 * @brief Loads firewall rules from a text file.
 *
 * Each non-empty, non-comment line must follow:
 *   <RuleNum> <SRC|DST|PRO> <Value> <ALLOW|DENY>
 *
 * Lines starting with '#' are treated as comments and skipped.
 *
 * @param filepath Path to the rules file.
 * @return Vector of Rule structs in file order.
 * @throws runtime_error on file open failure or malformed content.
 */
vector<Rule> load_rules(const string& filepath)
{
    ifstream file(filepath);
    if (!file) {
        throw runtime_error(
            "Cannot open rules file: \"" + filepath +
            "\". Check the path and make sure the file exists."
        );
    }

    vector<Rule> rules;
    string       line;
    int          line_num = 0;

    while (getline(file, line)) {
        line_num++;

        // Skip blank lines and comments
        if (line.empty() || line[0] == '#') continue;

        // Remove trailing carriage return (Windows line endings)
        if (!line.empty() && line.back() == '\r') line.pop_back();

        istringstream ss(line);
        Rule   r;
        string num_str;

        if (!(ss >> num_str >> r.applied >> r.value >> r.decision)) {
            throw runtime_error(
                "Malformed rule on line " + to_string(line_num) +
                " in \"" + filepath + "\".\n"
                "  Expected : <RuleNum> <SRC|DST|PRO> <Value> <ALLOW|DENY>\n"
                "  Got      : \"" + line + "\""
            );
        }

        // Validate rule number
        try {
            r.num = stoi(num_str);
        } catch (...) {
            throw runtime_error(
                "Invalid rule number \"" + num_str + "\" on line " +
                to_string(line_num) + ". Must be a positive integer."
            );
        }

        // Validate Applied-To field
        if (r.applied != "SRC" && r.applied != "DST" && r.applied != "PRO") {
            throw runtime_error(
                "Unknown field \"" + r.applied + "\" on line " + to_string(line_num) +
                ". Valid values are: SRC, DST, PRO."
            );
        }

        // Validate protocol value when field is PRO
        if (r.applied == "PRO" &&
            r.value != "TCP" && r.value != "UDP" && r.value != "ICMP") {
            throw runtime_error(
                "Unknown protocol \"" + r.value + "\" on line " + to_string(line_num) +
                ". Valid protocols are: TCP, UDP, ICMP."
            );
        }

        // Validate decision
        if (r.decision != "ALLOW" && r.decision != "DENY") {
            throw runtime_error(
                "Invalid decision \"" + r.decision + "\" on line " + to_string(line_num) +
                ". Must be ALLOW or DENY."
            );
        }

        rules.push_back(r);
    }

    if (rules.empty()) {
        throw runtime_error(
            "Rules file \"" + filepath + "\" is empty or has no valid rules."
        );
    }

    file.close();
    log_event("Loaded " + to_string(rules.size()) + " rules from \"" + filepath + "\".");
    return rules;
}

/**
 * @brief Validates loaded rules for duplicate rule numbers.
 *        Prints warnings to console but does not throw.
 *
 * @param rules The loaded rules vector.
 */
void validate_rules(const vector<Rule>& rules)
{
    map<int, int> seen;
    bool          has_warning = false;

    for (const auto& r : rules) {
        if (++seen[r.num] > 1) {
            cout << "  [!] Warning: Duplicate rule number " << r.num
                 << " found. Only the first occurrence will be used.\n";
            log_event("[Warning] Duplicate rule number " + to_string(r.num));
            has_warning = true;
        }
    }

    if (!has_warning)
        print_success(to_string(rules.size()) + " rules loaded. No issues found.");
}

/**
 * @brief Saves the current rules vector back to the rules file.
 *        Called automatically after add / remove / edit operations.
 *
 * @param rules    Rules to write.
 * @param filepath Destination file path.
 * @throws runtime_error if the file cannot be written.
 */
void save_rules(const vector<Rule>& rules, const string& filepath)
{
    ofstream file(filepath);
    if (!file) {
        throw runtime_error(
            "Cannot write to rules file: \"" + filepath + "\". Check write permissions."
        );
    }
    for (const auto& r : rules)
        file << r.num << " " << r.applied << " " << r.value << " " << r.decision << "\n";

    file.close();
    log_event("Rules saved to \"" + filepath + "\".");
}

// ─────────────────────────────────────────────
//  Traffic Loading
// ─────────────────────────────────────────────

/**
 * @brief Parses and loads network traffic packets from a file.
 *
 * Packets are enclosed in [ ] and may be continuous across lines.
 * Format: [SRC:<ip>;DST:<ip>;PRO:<proto>;<hexdata>]
 *
 * Malformed packets are skipped with a warning; processing continues.
 *
 * @param filepath Path to the traffic file.
 * @return Vector of Packet structs.
 * @throws runtime_error if the file cannot be opened or no packets are found.
 */
vector<Packet> load_traffic(const string& filepath)
{
    ifstream file(filepath);
    if (!file) {
        throw runtime_error(
            "Cannot open traffic file: \"" + filepath +
            "\". Check the path and make sure the file exists."
        );
    }

    vector<Packet> packets;
    char           ch;
    int            packet_num = 0;

    while (file >> ch) {
        if (ch != '[') continue;

        packet_num++;
        Packet p;
        p.rule_num = -1;
        p.decision = "DENY";  // Safe default

        // Lambda: reads up to end_delim and strips the given prefix
        auto read_field = [&](const string& prefix, char end_delim) -> string {
            string raw;
            getline(file, raw, end_delim);
            size_t pos = raw.find(prefix);
            if (pos == string::npos) {
                throw runtime_error(
                    "Missing field \"" + prefix + "\" in packet #" +
                    to_string(packet_num) + ". Raw segment: \"" + raw + "\""
                );
            }
            return raw.substr(pos + prefix.length());
        };

        try {
            p.source_ip      = read_field("SRC:", ';');
            p.destination_ip = read_field("DST:", ';');
            p.protocol       = read_field("PRO:", ';');
            p.data           = read_field("",     ']');
        } catch (const runtime_error& e) {
            print_error(string(e.what()) + " Skipping packet.");
            log_event(string(e.what()));
            string skip;
            getline(file, skip, ']');
            continue;
        }

        // Warn on unrecognised protocol (packet still kept)
        if (p.protocol != "TCP" && p.protocol != "UDP" && p.protocol != "ICMP") {
            cout << "  [!] Warning: Packet #" << packet_num
                 << " has unknown protocol \"" << p.protocol
                 << "\". It will not match any PRO rule.\n";
            log_event("[Warning] Packet #" + to_string(packet_num) +
                      " unknown protocol: " + p.protocol);
        }

        packets.push_back(p);
    }

    if (packets.empty()) {
        throw runtime_error(
            "No valid packets found in file \"" + filepath + "\"."
        );
    }

    file.close();
    log_event("Loaded " + to_string(packets.size()) + " packets from \"" + filepath + "\".");
    return packets;
}

// ─────────────────────────────────────────────
//  Core Firewall Logic
// ─────────────────────────────────────────────

/**
 * @brief Applies firewall rules to every packet in order.
 *
 * The first matching rule wins. Packets with no matching rule are denied
 * by default and marked with rule_num = -1.
 *
 * @param rules   The loaded rules (checked in order).
 * @param packets The loaded packets (decision filled in-place).
 */
void apply_rules(const vector<Rule>& rules, vector<Packet>& packets)
{
    for (auto& pkt : packets) {
        bool matched = false;

        for (const auto& rule : rules) {
            bool rule_matches = false;

            if (rule.applied == "SRC")
                rule_matches = ip_matches(pkt.source_ip, rule.value);
            else if (rule.applied == "DST")
                rule_matches = ip_matches(pkt.destination_ip, rule.value);
            else if (rule.applied == "PRO")
                rule_matches = (pkt.protocol == rule.value);

            if (rule_matches) {
                pkt.rule_num = rule.num;
                pkt.decision = rule.decision;
                matched      = true;
                break;  // First match wins
            }
        }

        // Default deny — no rule matched
        if (!matched) {
            pkt.rule_num = -1;
            pkt.decision = "DENY";
        }
    }

    log_event("Rules applied to " + to_string(packets.size()) + " packets.");
}

// ─────────────────────────────────────────────
//  Statistics
// ─────────────────────────────────────────────

/** @brief Builds aggregated statistics from processed packets. */
Stats compute_stats(const vector<Packet>& packets)
{
    Stats s;
    s.total = (int)packets.size();

    for (const auto& pkt : packets) {
        if (pkt.decision == "ALLOW") s.allowed++;
        else                          s.denied++;
        s.rule_hit_count[pkt.rule_num]++;
    }
    return s;
}

// ─────────────────────────────────────────────
//  Output / Display
// ─────────────────────────────────────────────

/**
 * @brief Saves processing results to a .dat file.
 *
 * Format per line: SRC <ip> DST <ip> PRO <proto> <ALLOW|DENY> <rule|DEFAULT>
 *
 * @param packets  Processed packets.
 * @param filepath Output file path.
 * @throws runtime_error if the file cannot be created.
 */
void save_results(const vector<Packet>& packets, const string& filepath)
{
    ofstream out(filepath);
    if (!out) {
        throw runtime_error(
            "Cannot create result file: \"" + filepath +
            "\". Check write permissions for the directory."
        );
    }

    for (const auto& pkt : packets) {
        out << "SRC "  << pkt.source_ip
            << " DST " << pkt.destination_ip
            << " PRO " << pkt.protocol
            << " "     << pkt.decision
            << " "     << (pkt.rule_num == -1 ? "DEFAULT" : to_string(pkt.rule_num))
            << "\n";
    }

    out.close();
    log_event("Results saved to \"" + filepath + "\".");
    print_success("Results saved to \"" + filepath + "\".");
}

/**
 * @brief Prints all packet results as a formatted console table.
 */
void display_results(const vector<Packet>& packets)
{
    print_header("TRAFFIC RESULTS");

    cout << "  " << left
         << setw(18) << "SOURCE IP"
         << setw(20) << "DESTINATION IP"
         << setw(8)  << "PROTO"
         << setw(10) << "DECISION"
         << "RULE\n";
    cout << "  " << string(62, '-') << "\n";

    for (const auto& pkt : packets) {
        string rule_label      = (pkt.rule_num == -1) ? "DEFAULT" : to_string(pkt.rule_num);
        string decision_display = (pkt.decision == "ALLOW") ? "[ALLOW]" : "[DENY] ";

        cout << "  " << left
             << setw(18) << pkt.source_ip
             << setw(20) << pkt.destination_ip
             << setw(8)  << pkt.protocol
             << setw(10) << decision_display
             << rule_label << "\n";
    }

    cout << "  " << string(62, '-') << "\n";
    cout << "  Total: " << packets.size() << " packet(s)\n";
}

/**
 * @brief Prints aggregated traffic statistics to the console.
 */
void display_stats(const Stats& stats)
{
    print_header("TRAFFIC STATISTICS");

    cout << "  Total Packets  :  " << stats.total   << "\n";
    cout << "  Allowed        :  " << stats.allowed << "\n";
    cout << "  Denied         :  " << stats.denied  << "\n";

    if (stats.total > 0) {
        int pct = (stats.allowed * 100) / stats.total;
        cout << "  Allow Rate     :  " << pct << "%\n";
    }

    if (!stats.rule_hit_count.empty()) {
        cout << "\n  " << string(38, '-') << "\n";
        cout << "  Rule Hit Counts:\n\n";
        for (const auto& entry : stats.rule_hit_count) {
            // Safe label formatting regardless of rule number length
            string num_str = (entry.first == -1) ? "DEFAULT" : to_string(entry.first);
            string label   = "  Rule " + num_str;
            cout << left << setw(18) << label
                 << ":  " << entry.second << " packet(s)\n";
        }
    }

    cout << "\n  " << string(38, '-') << "\n";
}

/**
 * @brief Prints all loaded rules as a formatted console table.
 */
void display_rules(const vector<Rule>& rules)
{
    print_header("LOADED FIREWALL RULES");

    cout << "  " << left
         << setw(10) << "RULE NO"
         << setw(10) << "FIELD"
         << setw(25) << "VALUE"
         << "DECISION\n";
    cout << "  " << string(52, '-') << "\n";

    for (const auto& r : rules) {
        cout << "  " << left
             << setw(10) << r.num
             << setw(10) << r.applied
             << setw(25) << r.value
             << r.decision << "\n";
    }

    cout << "  " << string(52, '-') << "\n";
    cout << "  Total: " << rules.size() << " rule(s)\n";
}

// ─────────────────────────────────────────────
//  Rule Management — Add / Remove / Edit
// ─────────────────────────────────────────────

/**
 * @brief Interactively adds a new rule, saves it, and re-numbers if needed.
 *        Rule number is auto-assigned as max existing + 1.
 *
 * @param rules    Current rules vector (modified in-place).
 * @param filepath Rules file path for persistence.
 */
void add_rule(vector<Rule>& rules, const string& filepath)
{
    print_header("ADD NEW RULE");

    Rule r;

    // Auto-assign next sequential rule number
    int max_num = 0;
    for (const auto& rule : rules)
        if (rule.num > max_num) max_num = rule.num;
    r.num = max_num + 1;
    cout << "  New rule will be assigned number: " << r.num << "\n\n";

    // Applied-To field
    cout << "  Applied To (SRC / DST / PRO): ";
    cin  >> r.applied;
    if (r.applied != "SRC" && r.applied != "DST" && r.applied != "PRO") {
        print_error("Invalid field \"" + r.applied + "\". Must be SRC, DST, or PRO. Rule not added.");
        return;
    }

    // Value
    if (r.applied == "PRO") {
        cout << "  Protocol (TCP / UDP / ICMP): ";
        cin  >> r.value;
        if (r.value != "TCP" && r.value != "UDP" && r.value != "ICMP") {
            print_error("Invalid protocol \"" + r.value + "\". Must be TCP, UDP, or ICMP. Rule not added.");
            return;
        }
    } else {
        cout << "  IP Address (e.g. 192.168.1.1 or 192.168.1-10.255): ";
        cin  >> r.value;
    }

    // Decision
    cout << "  Decision (ALLOW / DENY): ";
    cin  >> r.decision;
    if (r.decision != "ALLOW" && r.decision != "DENY") {
        print_error("Invalid decision \"" + r.decision + "\". Must be ALLOW or DENY. Rule not added.");
        return;
    }

    rules.push_back(r);

    try {
        save_rules(rules, filepath);
        print_success("Rule " + to_string(r.num) + " added: " +
                      r.applied + " " + r.value + " " + r.decision);
        log_event("Rule " + to_string(r.num) + " added.");
    } catch (const runtime_error& e) {
        print_error(e.what());
        log_event(string(e.what()));
    }
}

/**
 * @brief Interactively removes a rule by its rule number.
 *        Displays rules first so the user can see what's available.
 *
 * @param rules    Current rules vector (modified in-place).
 * @param filepath Rules file path for persistence.
 */
void remove_rule(vector<Rule>& rules, const string& filepath)
{
    print_header("REMOVE RULE");
    display_rules(rules);

    cout << "\n  Enter rule number to remove (0 to cancel): ";
    int target;
    cin >> target;

    if (target == 0) { print_info("Remove cancelled."); return; }

    auto it = find_if(rules.begin(), rules.end(),
                      [target](const Rule& r){ return r.num == target; });

    if (it == rules.end()) {
        print_error("Rule number " + to_string(target) + " not found.");
        return;
    }

    rules.erase(it);

    try {
        save_rules(rules, filepath);
        print_success("Rule " + to_string(target) + " removed successfully.");
        log_event("Rule " + to_string(target) + " removed.");
    } catch (const runtime_error& e) {
        print_error(e.what());
        log_event(string(e.what()));
    }
}

/**
 * @brief Interactively edits an existing rule by its rule number.
 *        Shows current values as prompts so the user knows what to change.
 *
 * @param rules    Current rules vector (modified in-place).
 * @param filepath Rules file path for persistence.
 */
void edit_rule(vector<Rule>& rules, const string& filepath)
{
    print_header("EDIT RULE");
    display_rules(rules);

    cout << "\n  Enter rule number to edit (0 to cancel): ";
    int target;
    cin >> target;

    if (target == 0) { print_info("Edit cancelled."); return; }

    auto it = find_if(rules.begin(), rules.end(),
                      [target](const Rule& r){ return r.num == target; });

    if (it == rules.end()) {
        print_error("Rule number " + to_string(target) + " not found.");
        return;
    }

    cout << "\n  Current rule: " << it->num << " "
         << it->applied << " " << it->value << " " << it->decision << "\n\n";

    // New Applied-To
    string new_applied;
    cout << "  New Applied To [current: " << it->applied << "] (SRC / DST / PRO): ";
    cin  >> new_applied;
    if (new_applied != "SRC" && new_applied != "DST" && new_applied != "PRO") {
        print_error("Invalid field \"" + new_applied + "\". Edit cancelled.");
        return;
    }

    // New Value
    string new_value;
    if (new_applied == "PRO") {
        cout << "  New Protocol [current: " << it->value << "] (TCP / UDP / ICMP): ";
        cin  >> new_value;
        if (new_value != "TCP" && new_value != "UDP" && new_value != "ICMP") {
            print_error("Invalid protocol \"" + new_value + "\". Edit cancelled.");
            return;
        }
    } else {
        cout << "  New IP Address [current: " << it->value << "]: ";
        cin  >> new_value;
    }

    // New Decision
    string new_decision;
    cout << "  New Decision [current: " << it->decision << "] (ALLOW / DENY): ";
    cin  >> new_decision;
    if (new_decision != "ALLOW" && new_decision != "DENY") {
        print_error("Invalid decision \"" + new_decision + "\". Edit cancelled.");
        return;
    }

    it->applied  = new_applied;
    it->value    = new_value;
    it->decision = new_decision;

    try {
        save_rules(rules, filepath);
        print_success("Rule " + to_string(target) + " updated successfully.");
        log_event("Rule " + to_string(target) + " edited.");
    } catch (const runtime_error& e) {
        print_error(e.what());
        log_event(string(e.what()));
    }
}

// ─────────────────────────────────────────────
//  CLI Interactive Menu
// ─────────────────────────────────────────────

/**
 * @brief Runs the interactive command-line menu loop.
 *
 * Loads rules and traffic on startup, then presents the menu repeatedly
 * until the user chooses to exit.
 *
 * @param rules_file   Path to the rules file (from CLI args or default).
 * @param traffic_file Path to the traffic file (from CLI args or default).
 */
void run_menu(const string& rules_file, const string& traffic_file)
{
    string cur_rules_file   = rules_file;
    string cur_traffic_file = traffic_file;

    vector<Rule>   rules;
    vector<Packet> packets;

    // ── Initial load ──────────────────────────────────────────────────────
    try {
        rules = load_rules(cur_rules_file);
        validate_rules(rules);
        packets = load_traffic(cur_traffic_file);
        apply_rules(rules, packets);
        print_success("Ready — " + to_string(packets.size()) + " packets loaded.");
    } catch (const runtime_error& e) {
        print_error(e.what());
        log_event(string(e.what()));
        pause_prompt();
        return;
    }

    int choice = 0;
    while (true) {
        clear_screen();

        // ── Menu header ───────────────────────────────────────────────────
        cout << "\n";
        cout << "  ============================================\n";
        cout << "       FIREWALL v" << VERSION << "  |  Main Menu\n";
        cout << "  ============================================\n\n";
        cout << "    Rules File   : " << cur_rules_file   << "\n";
        cout << "    Traffic File : " << cur_traffic_file << "\n";
        cout << "    Rules Loaded : " << rules.size()     << "\n";
        cout << "    Packets      : " << packets.size()   << "\n\n";
        cout << "  --------------------------------------------\n";
        cout << "   RESULTS\n";
        cout << "     1. Display Results\n";
        cout << "     2. Display Statistics\n";
        cout << "     3. Save Results to File\n\n";
        cout << "   RULES MANAGEMENT\n";
        cout << "     4. View Rules\n";
        cout << "     5. Add Rule\n";
        cout << "     6. Remove Rule\n";
        cout << "     7. Edit Rule\n\n";
        cout << "   OTHER\n";
        cout << "     8. Change Traffic File\n";
        cout << "     9. Re-run Analysis\n";
        cout << "    10. Exit\n";
        cout << "  --------------------------------------------\n\n";
        cout << "  Enter choice: ";
        cin  >> choice;

        // Handle non-numeric input
        if (cin.fail()) {
            cin.clear();
            cin.ignore(1000, '\n');
            print_error("Invalid input. Please enter a number from 1 to 10.");
            pause_prompt();
            continue;
        }

        switch (choice) {

            // ── 1. Display Results ────────────────────────────────────────
            case 1:
                display_results(packets);
                pause_prompt();
                break;

            // ── 2. Display Statistics ─────────────────────────────────────
            case 2: {
                Stats s = compute_stats(packets);
                display_stats(s);
                pause_prompt();
                break;
            }

            // ── 3. Save Results ───────────────────────────────────────────
            case 3: {
                print_header("SAVE RESULTS");
                // Use read_line so paths with spaces work correctly
                string outpath = read_line(
                    "  Enter output file path\n"
                    "  (Press Enter for default \"" + DEFAULT_RESULT + "\"): "
                );
                if (outpath.empty()) outpath = DEFAULT_RESULT;
                try {
                    save_results(packets, outpath);
                } catch (const runtime_error& e) {
                    print_error(e.what());
                    log_event(string(e.what()));
                }
                pause_prompt();
                break;
            }

            // ── 4. View Rules ─────────────────────────────────────────────
            case 4:
                display_rules(rules);
                pause_prompt();
                break;

            // ── 5. Add Rule ───────────────────────────────────────────────
            case 5:
                add_rule(rules, cur_rules_file);
                apply_rules(rules, packets);
                pause_prompt();
                break;

            // ── 6. Remove Rule ────────────────────────────────────────────
            case 6:
                remove_rule(rules, cur_rules_file);
                apply_rules(rules, packets);
                pause_prompt();
                break;

            // ── 7. Edit Rule ──────────────────────────────────────────────
            case 7:
                edit_rule(rules, cur_rules_file);
                apply_rules(rules, packets);
                pause_prompt();
                break;

            // ── 8. Change Traffic File ────────────────────────────────────
            case 8: {
                print_header("CHANGE TRAFFIC FILE");
                // read_line supports paths with spaces
                string new_path = read_line("  Enter new traffic file path: ");
                if (new_path.empty()) {
                    print_error("No path entered. Operation cancelled.");
                } else {
                    try {
                        packets = load_traffic(new_path);
                        apply_rules(rules, packets);
                        cur_traffic_file = new_path;
                        print_success("Traffic file changed. " +
                                      to_string(packets.size()) + " packets loaded.");
                    } catch (const runtime_error& e) {
                        print_error(e.what());
                        log_event(string(e.what()));
                    }
                }
                pause_prompt();
                break;
            }

            // ── 9. Re-run Analysis ────────────────────────────────────────
            case 9:
                print_header("RE-RUN ANALYSIS");
                try {
                    rules   = load_rules(cur_rules_file);
                    validate_rules(rules);
                    packets = load_traffic(cur_traffic_file);
                    apply_rules(rules, packets);
                    print_success("Re-run complete. " +
                                  to_string(packets.size()) + " packets processed.");
                } catch (const runtime_error& e) {
                    print_error(e.what());
                    log_event(string(e.what()));
                }
                pause_prompt();
                break;

            // ── 10. Exit ──────────────────────────────────────────────────
            case 10:
                clear_screen();
                cout << "\n  Goodbye! Session logged to \"" << LOG_FILE << "\".\n\n";
                log_event("Session ended by user.");
                return;

            default:
                print_error("Invalid option. Please enter a number from 1 to 10.");
                pause_prompt();
                break;
        }
    }
}
