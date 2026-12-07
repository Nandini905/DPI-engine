import pathlib, struct, subprocess, tempfile, sys, time, statistics, platform
binary = str(pathlib.Path(sys.argv[1]).resolve())
def capture(path, count, endian):
    eth = bytes.fromhex("00112233445566778899aabb0800")
    ip = bytes.fromhex("4500001c0000000040110000c0000201c6336402")
    udp = struct.pack("!HHHH", 12345, 53, 8, 0)
    frame = eth + ip + udp
    with open(path, "wb") as f:
        f.write(struct.pack(endian+"IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        record = struct.pack(endian+"IIII", 1, 0, len(frame), len(frame)) + frame
        for _ in range(count):
            f.write(record)
def run(path, count):
    result = subprocess.run([binary, str(path)], capture_output=True, text=True, check=True, timeout=60)
    assert f"Total packets read:  {count}\n" in result.stdout, result.stdout[-1000:]
    assert "Parse errors:        0" in result.stdout
    assert "192.0.2.1" in result.stdout and "198.51.100.2" in result.stdout
    assert "12345" in result.stdout and "[UDP]" in result.stdout
with tempfile.TemporaryDirectory() as tmp:
    p = pathlib.Path(tmp)/"sample.pcap"
    for endian in ("<", ">"):
        capture(p, 3, endian)
        run(p, 3)
    p.write_bytes(b"invalid")
    assert subprocess.run([binary, str(p)], capture_output=True).returncode != 0
    print("PASS: little/big endian PCAP, UDP decoding, invalid header rejection")
    count = 10000
    capture(p, count, "<")
    samples = []
    for _ in range(5):
        start = time.perf_counter()
        run(p, count)
        samples.append(time.perf_counter()-start)
    print("Platform:", platform.platform())
    print("Packets per run:", count)
    print("Elapsed seconds:", samples)
    print("Median end-to-end packets/sec:", round(count/statistics.median(samples)))
    print("Includes CLI formatting, subprocess and output capture; not parser-only throughput.")
