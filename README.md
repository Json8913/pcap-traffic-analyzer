# PCAP Traffic Analyzer

I built this Python tool to summarise saved packet captures. It counts transport protocols and lists endpoint pairs and DNS queries. Use captures you have permission to inspect.

## Run it

```sh
python3 -m pip install -r requirements.txt
python3 make_sample_pcap.py
python3 pcap_summary.py sample.pcap --top 5
```

Run `python3 gui.py` for the Tkinter app.

## Example

![Summary of the generated packet capture](screenshots/pcap-analyzer-demo.png)

The generated capture has four packets: three TCP packets and one UDP DNS query for `example.test`.

## What I'd improve

Add JSON export and clearer errors for damaged captures.
