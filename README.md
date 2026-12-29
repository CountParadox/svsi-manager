# SVSI Manager

Unofficial, and not affiliated with AMX or HARMAN. Finds AMX SVSI N-Series units on the LAN whatever IP address they have, sets them up, and routes encoders to decoders.
Web UI on port 8470. Run with `docker compose up -d --build`.

![Units found on several subnets](docs/units.png)

**There is no login.** Anyone who can reach the port can reconfigure units, so keep it on the LAN and don't expose it to the internet.

## Routing
Encoders across the top, decoders down the side, both in alphabetical order. Click a square to switch, or an encoder's name to send it to every decoder. Untick "Audio follows video" to route sound separately. "USB follows video" moves the decoder's USB connection too.

![Routing grid with one decoder taking its audio from a different encoder](docs/routing.png)

## Changing a unit
- **Address:** DHCP, static or AutoIP.
- **Basics:** name, stream numbers, mute, announcements and port options.
- **Multicast address:** a custom prefix.
- **AES67 audio:** address, port, 2 or 8 channels. Encoders that support it (N2412A) only. The unit's normal audio stream is off while it's on.
- **Video input (EDID):** 720p60 to 4K60 presets, or the unit's own factory EDIDs.
- **USB and KVM, serial port.**
- **No-signal graphics:** upload an image, make it the default, delete your others. This goes through the unit's web page, trying the factory login first and asking only if the unit uses a different one. That isn't saved. The login crosses the network unencrypted, as it does in a browser, unless the unit is set to HTTPS only. The stock image stays on the unit: the firmware accepts the delete command but ignores it.

![Address and settings for one unit](docs/unit.png)

## Bulk changes
Tick units (or use "Select units") to change them together: DHCP, AutoIP, static addresses handed out in order from a range, names with a `{n}` counter, stream numbers, multicast addresses, AES67, EDID, USB, serial, graphics, Identify and Reboot. Addresses in use are skipped and the plan is shown first. Units that fail stay ticked so they can be retried.

"Assign multicast addresses" puts encoders on one prefix with a unique stream number each, and moves the decoders showing them at the same time.

![Previewing multicast addresses](docs/bulk.png)

Screenshots show simulated units (`PORT=8999 python3 tests/test_server.py demo`).

The footer shows the version and build, and has a button for a surprise. While that theme is on, the graphics sections also offer matching no-signal, no-source, local content and other screens, drawn with each unit's name, one at a time or all at once. Uploading a design again replaces the earlier copy.

![The seven themed screens](docs/eva-graphics.png)

## How it works
- Units multicast a discovery packet to 239.254.12.16:50019 every 10 s, and it carries their MAC, IP, serial and name. The app also watches for ARP and IGMP from the SVSI OUI (00:19:0b), and an ARP sweep covers units with announcements turned off.
- To reach a unit on a foreign subnet, the app borrows a free address there (checked by ARP) on an ipvlan interface in a private network namespace. The host's own interfaces, addresses and routes are not changed.
- Status: `getStatus` on UDP 50001. Commands: TCP 50002, falling back to 50001.
- Address changes: `setSettings:ipset:ip,mask,gw`, `ipdhcp` or `ipautoip` start a trial that a power cycle reverts. Once the unit answers at its new address the app sends `ipsave`.
- Custom multicast: `setSettings:userMCIP` is only a prefix. With 239.10.20.1 and stream 5, video goes to 239.10.20.5 and audio to 239.10.148.5 (third number plus 128). Above stream 255 the stream number replaces the third number too. A decoder needs the same prefix as its encoder.
- AES67: `aes67MCIPAddr:`, `aes67Port:`, `aes67Channels:` and `aes67Audio:on|off`, without `setSettings:`. EDID: `setSettings:setedid:<512 hex digits>` or `setSettings:resetedid:<type>`. Serial: `serSet:baud,bits,parity,stop`, where parity is `none`, `1` (odd) or `2` (even).
- Video is multicast at tens of Mbps per encoder or more. Use a switch with IGMP snooping, or every port gets every stream.

## Windows
Download `SVSI-Manager.exe` from the Releases page. It isn't signed, so SmartScreen will warn about it.

Pushing a `v*` tag builds the exe on GitHub and publishes a release. `./build-windows.sh` builds `dist/SVSI-Manager.exe` (needs Docker; uses PyInstaller under Wine). It is one file with nothing to install, and opens the UI at http://127.0.0.1:8470, reachable from that PC only.

- Needs administrator rights, because it reaches units on other subnets by adding a temporary address to the PC's adapter. These are removed on exit or after 3 idle minutes, and never survive a reboot.
- Listens on every connected adapter. Windows Firewall must allow it, or announcements won't arrive.
- Can't watch ARP/IGMP traffic, and extra sweeps are limited to /22. A unit with announcements off on an unknown subnet is easier to find with the Docker version.

## Home Assistant
There is an add-on in [CountParadox's add-on repository](https://github.com/CountParadox/hassio-addons), which opens the app from the sidebar.

## Settings
`PORT` (default 8470), `IFACE` (default: the interface with the default route). `BIND` is the address the web UI listens on (default: all), and `ALLOW` limits it to certain client addresses, separated by spaces. The Docker version needs a Linux host, not Docker Desktop. Units must be on the same layer 2 network (VLAN) as the host.

## Tests
`python3 tests/test_server.py` (needs Python 3.12+) runs against a simulated unit. `python3 tests/test_winl2.py` covers the Windows networking logic.

## Credits
The footer theme is adapted from [Evangelion UI](https://www.ff.bio/ui/evangelion) (MIT). Its fonts are subsets of Barlow Condensed, Share Tech Mono and Shippori Mincho B1 (SIL OFL 1.1).

## Tested with
Six N2412A encoders and five N2422A decoders on firmware 3/2/2022, using the Docker version. Finding, status, addresses, routing, multicast assignment and every setting above were changed on real units and read back. The following were not: whether a source follows an EDID preset, AES67 audio reaching other equipment, and USB devices and serial data passing through. Commands for other models come from AMX's API documents. The Windows version passes its tests on Windows and runs under Wine, but has not been tried with real units yet.
