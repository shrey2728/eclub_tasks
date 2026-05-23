"""
Autonomous Wildlife Reserve Monitoring Station Protocol
Author: Redesigned for Arushi & Abhik
Language: Python 3
Constraints: Max 32-byte packet size, Max 256-byte memory footprint per device.
"""

import time
import random

class ReliableStation:
    # --- Framing Control Characters ---
    START_BYTE = 0x7E  # Flags the absolute start of a frame boundary
    STOP_BYTE  = 0x7D  # Flags the absolute end of a frame boundary
    ESC_BYTE   = 0x7C  # Prefix used to escape structural conflicts inside payload
    
    # --- Frame Type Identifiers ---
    TYPE_DATA  = 0x01
    TYPE_ACK   = 0x02

    def __init__(self, station_id: str):
        self.station_id = station_id
        
        # --- Protocol State Engine (Alternating Bit Protocol) ---
        self.next_tx_seq = 0       # Sequence bit for the next outbound DATA packet (0 or 1)
        self.expected_rx_seq = 0   # Sequence bit expected on the next inbound DATA packet (0 or 1)
        
        # --- Low-Footprint Buffers ---
        self.rx_stream_buffer = bytearray()  # Mimics continuous hardware serial buffer tape
        self.tx_holding_packet = None        # Retain copy of unacknowledged data for retransmissions
        self.last_tx_time = 0.0              # Track last transmission timestamp
        self.timeout_duration = 1.0          # Time to wait (seconds) before assuming packet loss
        
        # --- Application Layer Outbox ---
        self.delivered_messages = []

    @staticmethod
    def calc_crc8(data: bytes) -> int:
        """
        Computes a lightweight 8-bit CRC using the 0x07 polynomial (CRC-8-CCITT).
        Ensures high-fidelity error detection within minimal memory.
        """
        crc = 0x00
        for byte in data:
            crc ^= byte
            for _ in range(8):
                if crc & 0x80:
                    crc = (crc << 1) ^ 0x07
                else:
                    crc <<= 1
                crc &= 0xFF
        return crc

    def _stuff_data(self, raw_payload: bytes) -> bytes:
        """
        Scans a payload and transparently escapes instances of structural control bytes.
        Ensures that START_BYTE and STOP_BYTE only represent physical framing boundaries.
        """
        stuffed = bytearray()
        for byte in raw_payload:
            if byte in (self.START_BYTE, self.STOP_BYTE, self.ESC_BYTE):
                stuffed.append(self.ESC_BYTE)
                stuffed.append(byte ^ 0x20)  # XOR with 0x20 provides standard data variance
            else:
                stuffed.append(byte)
        return bytes(stuffed)

    def _unstuff_data(self, stuffed_payload: bytes) -> bytes:
        """
        Reverses the byte-stuffing process, restoring original literal data bytes.
        """
        unstuffed = bytearray()
        i = 0
        while i < len(stuffed_payload):
            if stuffed_payload[i] == self.ESC_BYTE:
                if i + 1 < len(stuffed_payload):
                    unstuffed.append(stuffed_payload[i+1] ^ 0x20)
                    i += 2
                else:
                    return b""  # Guard against malformed trailing escape sequence truncated by channel
            else:
                unstuffed.append(stuffed_payload[i])
                i += 1
        return bytes(unstuffed)

    def create_packet(self, pkt_type: int, seq: int, payload: bytes) -> bytes:
        """
        Builds a fully-wrapped, structured network packet.
        Format: [START] [TYPE] [SEQ] [LEN] [STUFFED PAYLOAD] [STUFFED CRC] [STOP]
        """
        stuffed_payload = self._stuff_data(payload)
        header = bytes([pkt_type, seq, len(stuffed_payload)])
        crc = self.calc_crc8(header + stuffed_payload)
        stuffed_crc = self._stuff_data(bytes([crc]))
        
        packet = bytearray()
        packet.append(self.START_BYTE)
        packet.extend(header)
        packet.extend(stuffed_payload)
        packet.extend(stuffed_crc)
        packet.append(self.STOP_BYTE)
        return bytes(packet)

    def send_data(self, payload: bytes) -> bytes:
        """
        Application layer interface to queue data transmissions.
        Enforces Stop-and-Wait behavior and 32-byte strict packet limits.
        """
        if self.tx_holding_packet is not None:
            return b""  # Link state busy; awaiting acknowledgement of outstanding packet
        
        # Enforce structural headroom limits to stay strictly below 32 bytes post-byte-stuffing
        # Overhead: START(1) + HEADER(3) + CRC(up to 2) + STOP(1) = 7 bytes max.
        # Max stuffed payload size = 32 - 7 = 25 bytes.
        valid_len = 0
        stuffed_len = 0
        for byte in payload:
            cost = 2 if byte in (self.START_BYTE, self.STOP_BYTE, self.ESC_BYTE) else 1
            if stuffed_len + cost > 25:
                break
            stuffed_len += cost
            valid_len += 1
        payload = payload[:valid_len]
        
        packet = self.create_packet(self.TYPE_DATA, self.next_tx_seq, payload)
        self.tx_holding_packet = packet
        self.last_tx_time = time.time()
        return packet

    def receive_bytes(self, chunk: bytes) -> bytes:
        """
        Consumes an arbitrary fragment of bytes arriving from the continuous serial stream.
        Handles parsing, synchronization recovery, error checking, and ACK responses.
        """
        self.rx_stream_buffer.extend(chunk)
        
        # --- Memory Constraint Guard ---
        # Caps buffer history dynamically to keep total device footprint below 256 bytes.
        if len(self.rx_stream_buffer) > 128:
            self.rx_stream_buffer = self.rx_stream_buffer[-128:]

        tx_response_stream = bytearray()

        # --- Synchronization & Parsing Loop ---
        while self.START_BYTE in self.rx_stream_buffer:
            start_idx = self.rx_stream_buffer.index(self.START_BYTE)
            
            # If a STOP flag is missing down-stream, the frame is fragmented. Wait for more updates.
            if self.STOP_BYTE not in self.rx_stream_buffer[start_idx:]:
                break
                
            stop_idx = self.rx_stream_buffer.index(self.STOP_BYTE, start_idx)
            
            search_window = bytes(self.rx_stream_buffer[start_idx:stop_idx])
            latest_start_offset = search_window.rfind(self.START_BYTE)
            if latest_start_offset > 0:
                # We found a newer START_BYTE. Discard everything before it.
                del self.rx_stream_buffer[:start_idx + latest_start_offset]
                continue
                
            raw_frame = self.rx_stream_buffer[start_idx : stop_idx + 1]
            
            # Instantly slice out the identified window to manage buffer memory aggressively
            del self.rx_stream_buffer[:stop_idx + 1]

            # Validate baseline minimum packet length: [START, TYPE, SEQ, LEN, CRC, STOP] = 6 bytes
            if len(raw_frame) < 6: 
                continue

            pkt_type = raw_frame[1]
            seq = raw_frame[2]
            stuffed_len = raw_frame[3]
            
            # Structural alignment validation check
            if len(raw_frame) not in (6 + stuffed_len, 7 + stuffed_len):
                continue

            stuffed_payload = raw_frame[4 : 4 + stuffed_len]
            stuffed_crc = raw_frame[4 + stuffed_len : -1]
            
            unstuffed_crc_bytes = self._unstuff_data(stuffed_crc)
            if len(unstuffed_crc_bytes) != 1:
                continue
            received_crc = unstuffed_crc_bytes[0]

            # --- Checksum Integrity Verification ---
            if self.calc_crc8(raw_frame[1 : 4 + stuffed_len]) != received_crc:
                print(f"[{self.station_id}] Checksum Error! Corrupted chunk dropped.")
                continue

            # Safely unpack the data bytes
            payload = self._unstuff_data(stuffed_payload)

            # --- Packet Dispatch Engine ---
            if pkt_type == self.TYPE_DATA:
                if seq == self.expected_rx_seq:
                    self.delivered_messages.append(payload)
                    print(f"[{self.station_id}] DELIVERED VALID TELEMETRY: {payload.decode('utf-8', errors='ignore')}")
                    self.expected_rx_seq = 1 - self.expected_rx_seq  # Flip sequence expectations
                else:
                    print(f"[{self.station_id}] Dropped Duplicate Frame (Seq {seq}). Resending ACK.")
                
                # Always acknowledge a completely validated frame structure
                ack_pkt = self.create_packet(self.TYPE_ACK, seq, b"")
                tx_response_stream.extend(ack_pkt)

            elif pkt_type == self.TYPE_ACK:
                if seq == self.next_tx_seq and self.tx_holding_packet is not None:
                    print(f"[{self.station_id}] Valid ACK Seq {seq} Received. Clearing Transmit Block.")
                    self.tx_holding_packet = None
                    self.next_tx_seq = 1 - self.next_tx_seq  # Progress to next outbound sequence bit

        return bytes(tx_response_stream)

    def check_timeouts(self) -> bytes:
        """
        Triggers automatic data retransmissions if an outstanding ACK has expired.
        """
        if self.tx_holding_packet and (time.time() - self.last_tx_time > self.timeout_duration):
            print(f"[{self.station_id}] Timeout! Re-transmitting unacknowledged Seq {self.next_tx_seq}.")
            self.last_tx_time = time.time()
            return self.tx_holding_packet
        return b""


# =============================================================================
# ENVIRONMENT & SIMULATION LAYER (Advanced Noise Channel)
# =============================================================================

def advanced_noise_channel(packet: bytes) -> list[tuple[bytes, float]]:
    """
    Advanced noise channel that operates on packets.
    With a probability of 0.3, it injects one or more errors.
    Returns a list of (chunk, delay_in_seconds) to be transmitted.
    """
    if not packet:
        return []
        
    if random.random() >= 0.3:
        return [(packet, 0.0)]
        
    possible_errors = [
        "corrupt random bytes",
        "drop random bytes",
        "duplicate packets",
        "delay transmissions",
        "insert garbage bytes",
        "split packets across multiple updates",
        "merge multiple packets together"
    ]
    
    num_errors = random.randint(1, len(possible_errors))
    chosen_errors = random.sample(possible_errors, num_errors)
    
    print(f"\n[!] NOISE CHANNEL ACTIVATED: Injected {num_errors} error(s):")
    for err in chosen_errors:
        print(f"    - {err}")
        
    chunks = [bytearray(packet)]
    delays = [0.0]
    
    if "duplicate packets" in chosen_errors:
        chunks.append(bytearray(packet))
        delays.append(0.1)
        
    if "split packets across multiple updates" in chosen_errors:
        new_chunks = []
        new_delays = []
        for c, d in zip(chunks, delays):
            if len(c) > 2:
                split_point = random.randint(1, len(c)-1)
                new_chunks.append(c[:split_point])
                new_chunks.append(c[split_point:])
                new_delays.extend([d, 0.2])
            else:
                new_chunks.append(c)
                new_delays.append(d)
        chunks = new_chunks
        delays = new_delays
        
    if "merge multiple packets together" in chosen_errors:
        if len(chunks) > 1:
            chunks[0] = chunks[0] + chunks[1]
            del chunks[1]
            del delays[1]
        else:
            chunks[0] = chunks[0] + bytearray(packet)
            
    if "delay transmissions" in chosen_errors:
        delays[0] += random.uniform(0.5, 2.0)
        
    for i in range(len(chunks)):
        c = chunks[i]
        if "corrupt random bytes" in chosen_errors and len(c) > 0:
            idx = random.randrange(len(c))
            c[idx] ^= 0xFF
        if "drop random bytes" in chosen_errors and len(c) > 0:
            idx = random.randrange(len(c))
            del c[idx]
        if "insert garbage bytes" in chosen_errors:
            idx = random.randrange(len(c) + 1) if len(c) > 0 else 0
            c.insert(idx, random.randint(0, 255))
            
    return [(bytes(c), d) for c, d in zip(chunks, delays)]


# =============================================================================
# MAIN SYSTEM RUNTIME EXECUTION
# =============================================================================

def main():
    print("=====================================================================")
    print("                 DETAILED PROTOCOL PERFORMANCE TEST                 ")
    print("=====================================================================")
    
    print("\nSelect a Transmission Station:")
    print("1. Abhik_Node")
    print("2. Arushi_Node")
    
    choice = input("Enter your choice (1-2): ")
    if choice == '1':
        station_id = "Abhik_Node"
    else:
        station_id = "Arushi_Node"
        
    station = ReliableStation(station_id=station_id)
    
    while True:
        message = input("\nEnter the message to transmit (or type 'exit' to quit): ")
        if message.strip().lower() == 'exit':
            print("Exiting...")
            break
            
        payload = message.encode('utf-8')
        
        print("\n--- Processing Packet with Random Noise ---")
        start_time = time.time()
        
        # We fetch expected_rx_seq so the receiver accepts it as the next new packet
        packet = station.create_packet(pkt_type=station.TYPE_DATA, seq=station.expected_rx_seq, payload=payload)
        
        # Process packet through the advanced noise channel
        transmissions = advanced_noise_channel(packet)
        
        for chunk, delay in transmissions:
            if delay > 0:
                print(f"--- Channel delayed transmission by {delay:.2f} seconds ---")
                time.sleep(delay)
            print(f"Hex Input Stream (Transmitting): {chunk.hex().upper()}")
            station.receive_bytes(chunk)
        
        end_time = time.time()
        delivery_time = end_time - start_time
        
        print("\n=====================================================================")
        print("                     FINAL RESULTS                      ")
        print("=====================================================================")
        print(f"Total Packets Processed and Extracted: {len(station.delivered_messages)}")
        
        decoded_messages = [msg.decode('utf-8', errors='ignore') for msg in station.delivered_messages]
        print(f"Delivered Messages Content: {decoded_messages}")
        print(f"Time taken to deliver message: {delivery_time:.6f} seconds")
        print("=====================================================================")

if __name__ == "__main__":
    main()  