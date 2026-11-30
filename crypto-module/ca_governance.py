"""Raft-inspired election simulation of trusted logical AAs, without networking."""
from copy import deepcopy
import random
import re


class CAGovernance:
    MAX_ADVANCE_MS = 60000

    def __init__(self, authorities, timestamp=0, election_timeout_min_ms=100,
                 election_timeout_max_ms=500, heartbeat_interval_ms=50, rng=None):
        if (not isinstance(authorities, (list, tuple)) or not 2 <= len(authorities) <= 64
                or any(not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', name)
                       for name in authorities) or len(set(authorities)) != len(authorities)):
            raise ValueError('authorities must contain 2 to 64 distinct valid AA names.')
        self._integer(timestamp, 'time', 0)
        self._integer(election_timeout_min_ms, 'election_timeout_min_ms', 100)
        self._integer(election_timeout_max_ms, 'election_timeout_max_ms', 100)
        self._integer(heartbeat_interval_ms, 'heartbeat_interval_ms', 1)
        if not (heartbeat_interval_ms < election_timeout_min_ms
                < election_timeout_max_ms <= 500):
            raise ValueError('Require heartbeat < min timeout < max timeout <= 500ms.')
        self.rng = rng or random.SystemRandom()
        self.state = {'version': 2, 'time': timestamp, 'authorities': sorted(authorities),
                      'election_timeout_min_ms': election_timeout_min_ms,
                      'election_timeout_max_ms': election_timeout_max_ms,
                      'heartbeat_interval_ms': heartbeat_interval_ms, 'nodes': {},
                      'event_sequence': 0, 'recent_events': []}
        self.events = []
        self.events_truncated = False
        for name in self.state['authorities']:
            self.state['nodes'][name] = {'role': 'AA', 'term': 0, 'voted_for': None,
                                        'votes': [], 'online': True,
                                        'election_deadline': self._deadline(),
                                        'heartbeat_due': None}

    @staticmethod
    def _integer(value, label, minimum):
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise ValueError('%s must be an integer >= %d.' % (label, minimum))

    @classmethod
    def restore(cls, state, rng=None):
        if state.get('version') != 2:
            raise ValueError('Unsupported CA simulation state version.')
        result = cls.__new__(cls)
        result.state = deepcopy(state)
        result.state.setdefault('event_sequence', 0)
        result.state.setdefault('recent_events', [])
        result.rng = rng or random.SystemRandom()
        result.events = []
        result.events_truncated = False
        return result

    @property
    def quorum(self):
        return len(self.state['authorities']) // 2 + 1

    def _deadline(self):
        return self.state['time'] + self.rng.randint(
            self.state['election_timeout_min_ms'], self.state['election_timeout_max_ms'])

    def _emit(self, kind, **fields):
        event = dict(time=self.state['time'], type=kind, **fields)
        self.events.append(event)
        if kind != 'heartbeat':
            self.state['event_sequence'] += 1
            self.state['recent_events'].append(dict(event, sequence=self.state['event_sequence']))
            if len(self.state['recent_events']) > 60:
                self.state['recent_events'].pop(0)
        if len(self.events) > 256:
            self.events.pop(0)
            self.events_truncated = True

    def _follow(self, node, term):
        if term > node['term']:
            node['term'] = term
            node['voted_for'] = None
        node['role'] = 'AA'
        node['votes'] = []
        node['heartbeat_due'] = None

    def _request_vote(self, voter_name, candidate_name, term):
        voter = self.state['nodes'][voter_name]
        if not voter['online']:
            return False
        if term > voter['term']:
            self._follow(voter, term)
        if term < voter['term'] or voter['voted_for'] not in (None, candidate_name):
            return False
        voter['voted_for'] = candidate_name
        voter['election_deadline'] = self._deadline()
        self._emit('vote', voter=voter_name, candidate=candidate_name, term=term)
        return True

    def _heartbeat(self, leader_name):
        leader = self.state['nodes'][leader_name]
        for name, node in self.state['nodes'].items():
            if name == leader_name or not node['online']:
                continue
            if node['term'] > leader['term']:
                self._follow(leader, node['term'])
                leader['election_deadline'] = self._deadline()
                self._emit('step_down', authority=leader_name, term=leader['term'])
                return
            self._follow(node, leader['term'])
            node['election_deadline'] = self._deadline()
        leader['heartbeat_due'] = self.state['time'] + self.state['heartbeat_interval_ms']
        self._emit('heartbeat', authority=leader_name, term=leader['term'])

    def _elections(self, due):
        # Simultaneous expirations all self-vote before any requests arrive.
        # A split vote therefore requires another timeout and a higher term.
        requests = []
        for name in due:
            node = self.state['nodes'][name]
            node['role'] = 'candidate'
            node['term'] += 1
            node['voted_for'] = name
            node['votes'] = [name]
            node['election_deadline'] = self._deadline()
            requests.append((name, node['term']))
            self._emit('candidate', authority=name, term=node['term'])
        for name, term in requests:
            candidate = self.state['nodes'][name]
            for voter_name, voter in self.state['nodes'].items():
                if candidate['role'] != 'candidate' or candidate['term'] != term:
                    break
                if voter_name == name or not voter['online']:
                    continue
                granted = self._request_vote(voter_name, name, term)
                if voter['term'] > candidate['term']:
                    self._follow(candidate, voter['term'])
                    candidate['election_deadline'] = self._deadline()
                    break
                if granted:
                    candidate['votes'].append(voter_name)
            if (candidate['role'] == 'candidate' and candidate['term'] == term
                    and len(candidate['votes']) >= self.quorum):
                candidate['role'] = 'CA'
                self._emit('elected', authority=name, term=term, votes=list(candidate['votes']))
                self._heartbeat(name)

    def Genca(self, timestamp):
        """Advance virtual milliseconds and return the elected CA or None."""
        self._integer(timestamp, 'time', 0)
        if timestamp < self.state['time'] or timestamp - self.state['time'] > self.MAX_ADVANCE_MS:
            raise ValueError('time must be monotonic and advance at most 60000ms per request.')
        while True:
            active = [(name, node) for name, node in self.state['nodes'].items() if node['online']]
            deadlines = [node['heartbeat_due'] if node['role'] == 'CA'
                         else node['election_deadline'] for _, node in active]
            if not deadlines or min(deadlines) > timestamp:
                break
            self.state['time'] = min(deadlines)
            for name, node in active:
                if node['role'] == 'CA' and node['heartbeat_due'] <= self.state['time']:
                    self._heartbeat(name)
            due = [name for name, node in active if node['role'] != 'CA'
                   and node['election_deadline'] <= self.state['time']]
            self._elections(due)
        self.state['time'] = timestamp
        return self.snapshot()['CA']

    def set_online(self, name, online):
        if name not in self.state['nodes'] or not isinstance(online, bool):
            raise ValueError('authority must be a registered AA and online must be boolean.')
        node = self.state['nodes'][name]
        if node['online'] == online:
            return
        node['online'] = online
        self._follow(node, node['term'])  # A simulated restart preserves the term's vote.
        node['election_deadline'] = self._deadline()
        self._emit('online' if online else 'offline', authority=name)
        if online:
            for leader_name, leader in self.state['nodes'].items():
                if leader['online'] and leader['role'] == 'CA':
                    self._heartbeat(leader_name)
                    break

    def snapshot(self):
        online = sum(node['online'] for node in self.state['nodes'].values())
        leaders = [name for name, node in self.state['nodes'].items()
                   if node['online'] and node['role'] == 'CA']
        ca = leaders[0] if len(leaders) == 1 and online >= self.quorum else None
        return {'mode': 'simulation', 'time': self.state['time'], 'CA': ca,
                'term': max(node['term'] for node in self.state['nodes'].values()),
                'quorum': self.quorum, 'quorum_available': online >= self.quorum,
                'authorities': list(self.state['authorities']),
                'election_timeout_min_ms': self.state['election_timeout_min_ms'],
                'election_timeout_max_ms': self.state['election_timeout_max_ms'],
                'heartbeat_interval_ms': self.state['heartbeat_interval_ms'],
                'nodes': deepcopy(self.state['nodes']), 'events': deepcopy(self.events),
                'recent_events': deepcopy(self.state['recent_events']),
                'events_truncated': self.events_truncated}
