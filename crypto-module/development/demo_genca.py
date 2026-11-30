"""Run Genca HTTP examples in a temporary database: python -B -m development.demo_genca."""
import random
import tempfile
from unittest.mock import patch

from fastapi.testclient import TestClient

from DACF import create_app


def main():
    # Fixed RNG is only for this reproducible example; the API uses SystemRandom.
    with tempfile.TemporaryDirectory() as directory, patch(
            'ca_governance.random.SystemRandom', return_value=random.Random(42)):
        with TestClient(create_app(directory)) as client:
            def call(body):
                response = client.post('/v1/algorithm/genca', json=body)
                response.raise_for_status()
                result = response.json()
                print('%-10s time=%-4d CA=%-4s term=%d quorum=%d available=%s' % (
                    body['action'], result['time'], result['CA'], result['term'],
                    result['quorum'], result['quorum_available']))
                for event in result['events']:
                    if event['type'] == 'elected':
                        print('  elected: %s; term=%d; votes=%s' % (
                            event['authority'], event['term'], event['votes']))
                return result

            call({'action': 'init', 'authorities': ['AA1', 'AA2', 'AA3'], 'time': 0})
            first = call({'action': 'advance', 'time': 1000})
            assert first['CA'] is not None
            call({'action': 'set-online', 'authority': first['CA'], 'online': False})
            second = call({'action': 'advance', 'time': 2000})
            assert second['CA'] is not None and second['CA'] != first['CA']
            assert second['term'] > first['term']
            recovered = call({'action': 'set-online', 'authority': first['CA'], 'online': True})
            assert recovered['nodes'][first['CA']]['role'] == 'AA'
            call({'action': 'advance', 'time': 3000})


if __name__ == '__main__':
    main()
