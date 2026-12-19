"""Interpret the optional server trace. Never use it for traffic authorization."""

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def decode_peaks(line, intervals):
    """Return conservative share bounds in 63rds, with ambiguous winners explicit."""
    tag, sep, payload = line.partition(" ")
    if tag != "NBSR_PEAK199" or not sep or not 1 <= len(intervals) <= 3200:
        raise ValueError("peak trace header")
    if len(payload) != 2 * len(intervals):
        raise ValueError("peak trace length")
    result = []
    for i, row in enumerate(intervals):
        if row["tick"] != i + 1 or not 0 <= row["missing"] <= row["count"] <= 1023:
            raise ValueError("invalid server interval")
        peak = row["peak_us"]
        if not 0 <= peak <= 65535:
            raise ValueError("invalid peak")
        code = payload[2*i:2*i+2]
        if code == "__":
            if peak:
                raise ValueError("positive peak without phases")
            result.append(None)
            continue
        tx, rx = map(ALPHABET.index, code)
        if tx + rx > 63 or row["missing"] == row["count"]:
            raise ValueError("inconsistent peak")
        # Both components were rounded down. The third is the remainder.
        bounds = {
            "write_to_send": (tx, min(63, tx + 1)),
            "receive_to_wake": (rx, min(63, rx + 1)),
            "wake_to_read": (max(0, 61 - tx - rx), 63 - tx - rx),
        }
        dominant = "ambiguous"
        for phase, (low, _) in bounds.items():
            if all(low > high for other, (_, high) in bounds.items() if phase != other):
                dominant = phase
        if row["missing"]:
            dominant = "incomplete"
        result.append({"dominant": dominant, "bounds_63": bounds})
    return result
