#include "Functions.h"

/**
 * @brief Entry point for the Firewall application.
 *
 * Usage:
 *   ./firewall <rules_file> <traffic_file>
 *
 * If no arguments are provided, defaults to rules.txt and TrafficData.txt
 * in the current directory.
 */
int main(int argc, char* argv[])
{
    cout << "\n";
    cout << "╔══════════════════════════════════════╗\n";
    cout << "║       FIREWALL APPLICATION v" << VERSION << "    ║\n";
    cout << "╚══════════════════════════════════════╝\n";

    // ── Resolve file paths from CLI args or use defaults ──────────────────
    string rules_file   = (argc >= 2) ? argv[1] : "rules.txt";
    string traffic_file = (argc >= 3) ? argv[2] : "TrafficData.txt";

    if (argc < 3) {
        cout << "\n[Info] No file arguments provided. Using defaults:\n";
        cout << "       Rules   : " << rules_file   << "\n";
        cout << "       Traffic : " << traffic_file << "\n";
        cout << "\n       Usage: ./firewall <rules_file> <traffic_file>\n";
    } else {
        cout << "\n[Info] Rules file   : " << rules_file   << "\n";
        cout << "[Info] Traffic file : " << traffic_file << "\n";
    }

    log_event("=== Firewall session started ===");

    // ── Launch interactive menu ────────────────────────────────────────────
    run_menu(rules_file, traffic_file);

    return 0;
}
