# eclub_tasks
# Autonomous Station Bidirectional Stream Protocol
Designed for highly unreliable, boundaryless serial byte-streams under ultra-low memory footprints (Max 256 bytes).

## Architecture Details

### 1. Framed Synchronization (Byte Stuffing)
Because the channel merges transmissions and drops packet markers, we treat incoming data as an endless tape. 
* Every valid packet must start with `0x7E` and end with `0x7D`.
* If data inside the message contains `0x7E` or `0x7D`, the protocol automatically escapes it via an `0x7C` prefix byte.
* This ensures that if synchronization is broken by random noise bytes, the receiver can safely skip garbage bytes until it finds the next valid `0x7E` marker.

### 2. Error Mitigation Strategy
* **Corruption:** Handled via a cyclic redundancy check (`CRC-8-CCITT`). If noise mutates bits inside a payload or header, the calculated CRC fails, and the packet is immediately dropped.
* **Drops & Loss:** Handled using a **Stop-and-Wait Alternating Bit Protocol**. The sender maintains a copy of the transmitted packet until an explicit `ACK` containing the matching 1-bit sequence number (`0` or `1`) returns. If no ACK arrives within the timeout period, it retransmits.
* **Duplicates:** If an ACK is dropped in transit, the sender will retry. The receiver relies on its `expected_rx_seq` tracker to spot the repeated sequence number, silently drops the duplicate data, and re-sends the ACK.

### 3. Bidirectional Independence
Both stations run symmetric instances of this state machine. Arushi's station can push data frames while parsing inbound byte arrays containing a mix of Abhik's telemetry data or acknowledgements.

### 4. Memory Optimizations
* **Stream Slitting Guard:** If sync is lost during heavy monsoons, garbage data could inflate buffers. The implementation caps the stream window to a strict maximum of `128 bytes`, discarding older un-parseable data to respect the strict `256-byte` hardware memory constraint.
* No system dynamic memory allocations are used inside standard loops.
