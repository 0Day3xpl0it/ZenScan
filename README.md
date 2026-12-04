# pymap

Asynchronous network and port scanner in pure Python (3.10+). Only scan networks you own or may test.

## Install and test

    py -m pip install -e .[test]
    py -m pytest -q

## Usage

    py -m pymap 192.168.1.0/24 -sn              # host discovery
    py -m pymap 192.168.1.0/24 -F -sV --open    # top 100 TCP ports with versions
    py -m pymap 192.168.1.10 -A --script all -oN scan.txt -oX scan.xml -oJ scan.json -oG scan.gnmap
    py -m pymap 192.168.1.10 -sU -F             # curated common UDP ports

`-PS 22,80,443` sets the discovery ports, `-n` skips reverse DNS, `-v` shows progress.
Scripts: http-title, http-headers, banner, ftp-anon, redis-info, ssl-cert, smtp-commands.

## Behaviour notes

- One connection budget (set by `-T`) is shared by all hosts, including discovery probes.
- `-T0` to `-T2` send discovery probes one at a time.
- The scan delay (`-T0` to `-T2`, `--scan-delay`) is the gap between port probes to the same host. `--max-rate` is the limit across all hosts. Neither covers `-sV` or script connections.
- If no reverse-DNS lookup finishes for a whole DNS timeout, waiting hosts are reported without a name.
- Control characters are removed from every report format.
- Ctrl-C exits with code 130.
- One run covers at most 65536 targets; `--exclude` accepts CIDRs of any size.
- `-F` and the default UDP scan use the 24 common ports. An explicit `--top-ports N` pads to N with low-numbered ports.

## Windows notes

- Raw scans (`-sF -sN -sX -sA -sW`) are not available; `-sS` falls back to `-sT`.
- Without admin rights discovery uses TCP only, so quiet devices may look down. Use `-Pn`.
- Windows can take about 2 s to report a refused connection, so closed TCP ports may show as `filtered`.
- A VPN can block the LAN. Enable its "Allow LAN connections" option if every host looks down.
