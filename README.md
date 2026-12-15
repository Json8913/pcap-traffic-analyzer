# PCAP Traffic Analyzer

[![Tests](https://github.com/Json8913/pcap-traffic-analyzer/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/Json8913/pcap-traffic-analyzer/actions/workflows/checks.yml)

I built this Python tool to summarise saved packet captures. It counts transport protocols and lists endpoint pairs and DNS queries. Use captures you have permission to inspect.

## Run it

```sh
python3 -m pip install -r requirements.txt
python3 make_sample_pcap.py
python3 pcap_summary.py sample.pcap --top 5
```

Run `python3 pcap_summary.py sample.pcap --top 5 --json` to emit the same summary as JSON, suitable for piping into tools such as `jq`:

```sh
python3 pcap_summary.py sample.pcap --json | jq '.top_dns_queries'
```

The JSON includes the packet count, protocol counts, DNS packet count, and the top endpoint pairs and DNS queries. Text output remains the default.

Run `python3 gui.py` for the Tkinter app.

## Example

![Summary of the generated packet capture](screenshots/pcap-analyzer-demo.png)

The generated capture has four packets: three TCP packets and one UDP DNS query for `example.test`.
