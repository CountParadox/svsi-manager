# SVSI Manager

Unofficial, and not affiliated with AMX or HARMAN. Finds AMX SVSI N-Series units on the LAN whatever IP address they have, and sets their address and basic settings.
Web UI on port 8470. Run with `docker compose up -d --build`.

![Units found on several subnets](docs/units.png)

**There is no login.** Anyone who can reach the port can reconfigure units, so keep it on the LAN and don't expose it to the internet.

## Changing a unit
Set DHCP, static or AutoIP, plus the name, stream numbers and basic options.

![Address and settings for one unit](docs/unit.png)

## Bulk changes
Tick units (or use "Select units") to change them together: DHCP, AutoIP, static addresses handed out in order from a range, names with a `{n}` counter, stream numbers, other settings, Identify and Reboot. Addresses in use are skipped and the plan is shown first. Units that fail stay ticked so they can be retried.

![Previewing addresses for five units](docs/bulk.png)

Screenshots show simulated units (`PORT=8999 python3 tests/test_server.py demo`).

## How it works
- Units multicast a discovery packet to 239.254.12.16:50019 every 10 s, and it carries their MAC, IP, serial and name. The app also watches for ARP and IGMP from the SVSI OUI (00:19:0b), and an ARP sweep covers units with announcements turned off.
- To reach a unit on a foreign subnet, the app borrows a free address there (checked by ARP) on an ipvlan interface in a private network namespace. The host's own interfaces, addresses and routes are not changed.
- Status: `getStatus` on UDP 50001. Commands: TCP 50002, falling back to 50001.
- Address changes: `setSettings:ipset:ip,mask,gw`, `ipdhcp` or `ipautoip` start a trial that a power cycle reverts. Once the unit answers at its new address the app sends `ipsave`.

## Windows
Download `SVSI-Manager.exe` from the Releases page. It isn't signed, so SmartScreen will warn about it.

Pushing a `v*` tag builds the exe on GitHub and publishes a release. `./build-windows.sh` builds `dist/SVSI-Manager.exe` (needs Docker; uses PyInstaller under Wine). It is one file with nothing to install, and opens the UI at http://127.0.0.1:8470, reachable from that PC only.

- Needs administrator rights, because it reaches units on other subnets by adding a temporary address to the PC's adapter. These are removed on exit or after 3 idle minutes, and never survive a reboot.
- Listens on every connected adapter. Windows Firewall must allow it, or announcements won't arrive.
- Can't watch ARP/IGMP traffic, and extra sweeps are limited to /22. A unit with announcements off on an unknown subnet is easier to find with the Docker version.

## Settings
`PORT` (default 8470), `IFACE` (default: the interface with the default route). The Docker version needs a Linux host, not Docker Desktop. Units must be on the same layer 2 network (VLAN) as the host.

## Tests
`python3 tests/test_server.py` (needs Python 3.12+) runs against a simulated unit. `python3 tests/test_winl2.py` covers the Windows networking logic.

## Tested with
An N2412A encoder (finding, status, address changes and basic settings) and an N2422A decoder (finding and status only), both on firmware 3/2/2022, using the Docker version. Commands for other models come from AMX's API documents. The Windows version passes its tests on Windows and runs under Wine, but has not been tried with real units yet.
