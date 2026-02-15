# Task: NordVPN CLI Mapping & Documentation

## Status: In Progress

## Completed
1. **CLI Command Map** - Documented all top-level commands, subcommands, options, and aliases for NordVPN CLI v4.4.0
2. **Server Location Inventory** - Pulled all 111 countries, ~155 cities, 9 server groups via CLI
3. **Server Load Rankings** - Fetched 6,000 servers from NordVPN API (`https://api.nordvpn.com/v1/servers?limit=6000`), ranked 134 locations (excluding Australia) by avg load
4. **Saved load-ranked list** to `nordvpn-servers-by-load.txt`
5. **Latency Testing** - TCP connect latency (port 443, median of 3 attempts) to lowest-load server in each of 134 locations. 0 timeouts.
6. **Combined load + latency** into single ranked file sorted by latency (primary), load (secondary)
7. **Saved final results** to `nordvpn-servers-by-latency.txt`

## Remaining
8. **Deep-dive subcommands** still unmapped:
   - `nordvpn set` — all configurable options (technology, protocol, dns, killswitch, etc.)
   - `nordvpn allowlist` — add/remove ports, subnets
   - `nordvpn meshnet` — peer management, permissions, routing
   - `nordvpn fileshare` — send/receive/accept/cancel transfers

## Key Files
- `nordvpn-servers-by-load.txt` — 134 locations ranked by server load (generated)
- `nordvpn-servers-by-latency.txt` — 134 locations ranked by TCP latency + load (generated)
- `/tmp/nordvpn_servers.json` — raw API response (6000 servers, will need re-fetch after restart)
- `/tmp/tcp_ping.py` — TCP latency test script

## How to Resume
Tell Claude: "Continue from tasks-nordvpn-mapping.md — map the remaining NordVPN subcommands (set, allowlist, meshnet, fileshare)."
