# ZenScan (pymap)

Asynchronous network and port scanner in pure Python (3.10+), with no runtime dependencies.

> Only scan networks and systems you own or have written permission to test.

## Install

    pip install git+https://github.com/0day3xpl0it/ZenScan

This installs the `pymap` command. The package is called `pymap-scanner` and is not on PyPI.
On Windows, `py -m pip install ...` and `py -m pymap ...` work if `pip` or `pymap` is not on your PATH.

## Usage

    pymap 192.168.1.0/24 -sn              # host discovery
    pymap 192.168.1.0/24 -F -sV --open    # top 100 TCP ports with versions
    pymap 192.168.1.10 -A --script all -oN scan.txt -oX scan.xml -oJ scan.json -oG scan.gnmap
    pymap 192.168.1.10 -sU -F             # curated common UDP ports

`-PS 22,80,443` sets the discovery ports, `-n` skips reverse DNS, `-v` shows progress.
Scripts: http-title, http-headers, banner, ftp-anon, redis-info, ssl-cert, smtp-commands.

## Behaviour notes

- One connection budget (set by `-T`) is shared by all hosts, including discovery probes.
- `-T0` to `-T2` send discovery probes one at a time.
- `--max-rate` also covers raw probes and ICMP pings.
- The scan delay (`-T0` to `-T2`, `--scan-delay`) is the gap between port probes to the same host. `--max-rate` is the limit across all hosts. Neither covers `-sV` or script connections.
- If no reverse-DNS lookup finishes for a whole DNS timeout, waiting hosts are reported without a name.
- Control characters are removed from every report format.
- A host that cannot be scanned is reported with status `error`; the others are still reported and the exit code is 1.
- The connection budget is lowered to fit the open-file limit. Running out of local resources is reported as an error, never as a filtered port or a down host.
- Raw scans (`-sS -sF -sN -sX -sA -sW`) need Linux, root and IPv4. Elsewhere `-sS` falls back to `-sT` and the others stop with an error.
- Ctrl-C exits with code 130.
- One run covers at most 65536 targets; `--exclude` accepts CIDRs of any size.
- `-F` and the default UDP scan use the 24 common ports. An explicit `--top-ports N` pads to N with low-numbered ports.

## Windows notes

- Without admin rights discovery uses TCP only, so quiet devices may look down. Use `-Pn`.
- Windows can take about 2 s to report a refused connection, so closed TCP ports may show as `filtered`.
- A VPN can block the LAN. Enable its "Allow LAN connections" option if every host looks down.

## Development

    git clone https://github.com/0day3xpl0it/ZenScan
    cd ZenScan
    pip install -e ".[dev]"
    python -m pytest -q        # tests use local servers only
    python -m build            # wheel and source archive in dist/

## Licence

MIT, see [LICENSE](LICENSE).
