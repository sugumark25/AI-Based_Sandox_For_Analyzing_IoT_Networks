"""
Test script: trigger sandbox ingest for a high-score mirrored sample
and verify that a blocking command was created in the block manager DB.
"""
import pprint

from sandbox import ingest_sample
from block_manager import get_block_manager

sample = {
    'device_id': 'ESP32E-01',
    'timestamp': '2026-08-11T00:00:00Z',
    'src_ip': '192.0.2.123',
    'dst_ip': '192.168.1.10',
    'src_port': 12345,
    'dst_port': 80,
    'proto': 'TCP',
    'edge_score': 0.92,
    'features': [0.0]*22,
}

print('Submitting sample to sandbox.ingest_sample(...)')
rec = ingest_sample(sample)
pp = pprint.PrettyPrinter(indent=2)
print('Sandbox ingest result:')
pp.pprint(rec)

bm = get_block_manager()
pending = bm.get_pending_commands('ESP32E-01')
print('\nPending commands for device ESP32E-01:')
for cmd in pending:
    pp.pprint(cmd.to_dict())

if not pending:
    print('\nNo pending commands found — sandbox may have rejected the sample or DB path differs.')
else:
    print('\nTest succeeded: blocking command created.')


print('\n--- Forced-confirmation test (no features) ---')
sample2 = {
    'device_id': 'ESP32E-01',
    'timestamp': '2026-08-11T00:00:00Z',
    'src_ip': '192.0.2.124',
    'dst_ip': '192.168.1.10',
    'src_port': 23456,
    'dst_port': 80,
    'proto': 'TCP',
    # omit 'features' so sandbox falls back to heuristic
    'edge_score': 0.92,
}
rec2 = ingest_sample(sample2)
print('Sandbox ingest result (forced):')
pp.pprint(rec2)

pending2 = bm.get_pending_commands('ESP32E-01')
print('\nPending commands after forced sample:')
for cmd in pending2:
    pp.pprint(cmd.to_dict())

if pending2:
    print('\nForced test succeeded: blocking command created.')
else:
    print('\nForced test failed: no command created.')
