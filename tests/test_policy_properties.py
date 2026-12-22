"""Property-based tests for AllowPolicy using Hypothesis.

These tests complement the example-based tests in ``test_policy.py`` by
exploring the input space at random and checking invariants that should
hold across the entire space — pattern-matching corner cases (CIDR
boundaries, port handling, wildcard suffix bounds, monotonicity) where
hand-written examples are most likely to miss something.

All tests are pure: they construct ``AllowPolicy``, call ``is_allowed`` and
serialize the policy.  No audit hooks, no network, no filesystem.
"""

from __future__ import annotations

import collections
import fnmatch
import ipaddress
import itertools
import re

from hypothesis import assume, given
from hypothesis import strategies as st

from tethered._core import _serialize_allow_list
from tethered._policy import (
    AllowPolicy,
    _could_be_ip,
    _is_wildcard_pattern,
    _may_match_address_text,
    _NetworkRule,
    _normalize_host,
    _wildcard_relation,
)

# Constrained alphabets keep generated hostnames short, ASCII-only, and
# unable to look like IPs or localhost — so localhost detection doesn't
# interfere with the policy under test, and ``_could_be_ip`` reliably
# returns False for these synthetic hostnames.
_label = st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=8)
_hostname = st.lists(_label, min_size=1, max_size=4).map(".".join)
_port = st.integers(min_value=0, max_value=65535)


class TestNormalizeHostInvariants:
    @given(st.text(min_size=1, max_size=253))
    def test_strips_outer_whitespace(self, host):
        """Except next to a "%", where it tells a host from a scoped address (see below)."""
        assume("%" not in host)
        result = _normalize_host(host)
        assert result == result.strip()

    @given(st.text(min_size=1, max_size=253))
    def test_ascii_output_is_lowercase(self, host):
        result = _normalize_host(host)
        if result.isascii():
            assert result == result.lower()


# What a host with a "%" can be mistaken for: a name or an address that the
# policy below allows, in front of the "%" or anywhere else in the text.
_around_percent = st.one_of(
    st.sampled_from(["", " ", "\t", ":", ".", "::", "[", "]", "%", "\u00e9", "\u3002"]),
    st.sampled_from(["localhost", "host.example", "x.evil.test", "eth0", "1", "25"]),
    st.ip_addresses().map(str),
)
_host_with_percent = st.builds(
    lambda before, after: "".join(before) + "%" + "".join(after),
    st.lists(_around_percent, max_size=3),
    st.lists(_around_percent, max_size=3),
)


def _is_scoped_address(host):
    """An IPv6 address with a scope ID, all of it ASCII (the resolver gets IDNA otherwise)."""
    try:
        return host.isascii() and ipaddress.IPv6Address(host).scope_id is not None
    except ValueError:
        return False


class TestPercentSign:
    """Text after a "%" is dropped only where it is the scope ID of an IPv6 address.

    The resolver is given the whole host, so a policy that allows every address,
    localhost and the names in it still allows no host with a "%" but these.
    """

    @given(host=_host_with_percent, port=st.none() | _port)
    def test_only_a_scoped_address_is_allowed(self, host, port):
        policy = AllowPolicy(["0.0.0.0/0", "::/0", "localhost", "host.example"])
        assert policy.is_allowed(host, port) is _is_scoped_address(host)

    @given(host=_host_with_percent)
    def test_anything_else_is_matched_to_the_last_character(self, host):
        policy = AllowPolicy(["*.example.com"], allow_localhost=False)
        assert policy.is_allowed(f"{host}.evil.test") is False
        host = f"{host}.example.com"
        has_whitespace = any(c.isspace() for c in host)
        assert policy.is_allowed(host) is not (_is_scoped_address(host) or has_whitespace)


class TestCouldBeIpSound:
    """Soundness: every value ``ipaddress.ip_address`` accepts must pass the prefilter.

    A scope ID apart: ``_strip_scope_id`` has taken it off by then.

    ``is_allowed`` uses ``_could_be_ip`` to decide whether to take the IP path
    or the hostname path. If a real IP slipped through as False, it would be
    matched against hostname rules instead of CIDR/network rules.
    """

    @given(st.ip_addresses())
    def test_every_valid_ip_passes_prefilter(self, ip):
        assert _could_be_ip(str(ip)) is True


class TestCidrMembership:
    """A CIDR rule allows exactly the IPs that ``ipaddress`` says are in the network."""

    @given(
        net_addr=st.ip_addresses(v=4),
        prefix=st.integers(min_value=0, max_value=32),
        query=st.ip_addresses(v=4),
    )
    def test_ipv4_cidr_membership_round_trip(self, net_addr, prefix, query):
        network = ipaddress.ip_network(f"{net_addr}/{prefix}", strict=False)
        policy = AllowPolicy([str(network)], allow_localhost=False)
        assert policy.is_allowed(str(query)) is (query in network)

    @given(
        net_addr=st.ip_addresses(v=6),
        prefix=st.integers(min_value=0, max_value=128),
        query=st.ip_addresses(v=6),
    )
    def test_ipv6_cidr_membership_round_trip(self, net_addr, prefix, query):
        network = ipaddress.ip_network(f"{net_addr}/{prefix}", strict=False)
        policy = AllowPolicy([str(network)], allow_localhost=False)
        assert policy.is_allowed(str(query)) is (query in network)

    @given(
        net_addr=st.ip_addresses(v=4),
        prefix=st.integers(min_value=0, max_value=32),
        query=st.ip_addresses(v=4),
    )
    def test_ipv4_mapped_query_matches_like_its_ipv4_address(self, net_addr, prefix, query):
        network = ipaddress.ip_network(f"{net_addr}/{prefix}", strict=False)
        policy = AllowPolicy([str(network)], allow_localhost=False)
        assert policy.is_allowed(f"::ffff:{query}") is (query in network)

    @given(
        net_addr=st.ip_addresses(),
        prefix_fraction=st.floats(min_value=0, max_value=1),
        query=st.ip_addresses(),
    )
    def test_any_port_rule_lookup_agrees_with_ipaddress(self, net_addr, prefix_fraction, query):
        """Mixed families included: an address is never inside a network of the other family."""
        prefix = round(prefix_fraction * net_addr.max_prefixlen)
        network = ipaddress.ip_network(f"{net_addr}/{prefix}", strict=False)
        policy = AllowPolicy([str(network)], allow_localhost=False)
        assert policy._has_any_port_rule(str(query)) is (query in network)


def _in_ipv6(network):
    """Return an IPv6 network as it is, an IPv4 one as the IPv4-mapped forms of its addresses."""
    if network.version == 6:
        return network
    return ipaddress.ip_network(f"::ffff:{network.network_address}/{96 + network.prefixlen}")


class TestNetworkRuleRepresentation:
    """A network rule keeps integers; ``network`` rebuilds the ``ipaddress`` object."""

    @given(
        net_addr=st.ip_addresses(),
        prefix_fraction=st.floats(min_value=0, max_value=1),
        port=st.none() | st.integers(min_value=0, max_value=65535),
    )
    def test_network_survives_the_integer_representation(self, net_addr, prefix_fraction, port):
        prefix = round(prefix_fraction * net_addr.max_prefixlen)
        network = ipaddress.ip_network(f"{net_addr}/{prefix}", strict=False)

        rule = _NetworkRule.from_network(network, port)

        assert rule.network == network
        assert rule == (
            network.version,
            int(network.network_address),
            int(network.netmask),
            network.prefixlen,
            port,
        )

    @given(
        rule_addr=st.ip_addresses(),
        rule_fraction=st.floats(min_value=0, max_value=1),
        # None reuses the rule's address, so that nested blocks come up often,
        # and "mapped" its other form where it has one.
        scope_addr=st.sampled_from([None, "mapped"]) | st.ip_addresses(),
        scope_fraction=st.floats(min_value=0, max_value=1),
        rule_port=st.none() | st.sampled_from([80, 443]),
        scope_port=st.none() | st.sampled_from([80, 443]),
    )
    def test_cidr_overlap_agrees_with_ipaddress(
        self, rule_addr, rule_fraction, scope_addr, scope_fraction, rule_port, scope_port
    ):
        """The scope-overlap check compares integers; ``ipaddress.overlaps`` is the reference.

        An IPv4 network meets an IPv6 one with the IPv4-mapped forms of its
        addresses, and no IPv6 network covers it.
        """
        if scope_addr == "mapped" and rule_addr.version == 4:
            scope_addr = ipaddress.ip_address(f"::ffff:{rule_addr}")
        elif scope_addr in (None, "mapped"):
            scope_addr = rule_addr
        rule_net = ipaddress.ip_network(
            f"{rule_addr}/{round(rule_fraction * rule_addr.max_prefixlen)}", strict=False
        )
        scope_net = ipaddress.ip_network(
            f"{scope_addr}/{round(scope_fraction * scope_addr.max_prefixlen)}", strict=False
        )
        rule_text = f"[{rule_net.network_address}]/{rule_net.prefixlen}"
        if rule_port is not None:
            rule_text += f":{rule_port}"
        policy = AllowPolicy([rule_text])

        ports_disjoint = None not in (rule_port, scope_port) and rule_port != scope_port
        meets, met = scope_net, rule_net
        if scope_net.version != rule_net.version:
            meets, met = _in_ipv6(scope_net), _in_ipv6(rule_net)
        coverable = scope_net.version >= rule_net.version
        if not meets.overlaps(met) or ports_disjoint:
            expected = "none"
        elif meets.prefixlen >= met.prefixlen and coverable and scope_port == rule_port:
            expected = "full"
        else:
            expected = "partial"
        assert policy._check_cidr_overlap(scope_net, scope_port) == expected


# Every string of up to five characters over a small alphabet, brackets
# included: the reference that the relation of two patterns is checked against.
_SMALL_ALPHABET = "ab.[]"
_SMALL_STRINGS = tuple(
    "".join(chars)
    for length in range(6)
    for chars in itertools.product(_SMALL_ALPHABET, repeat=length)
)
_wildcard_pattern = (
    st.lists(
        st.sampled_from(["a", "b", ".", "*", "?", "[ab]", "[!a]", "[", "]"]),
        min_size=1,
        max_size=5,
    )
    .map("".join)
    .filter(_is_wildcard_pattern)
)


def _matches(pattern: str) -> frozenset[str]:
    matcher = re.compile(fnmatch.translate(pattern)).match
    return frozenset(s for s in _SMALL_STRINGS if matcher(s))


class TestWildcardRelationIsSound:
    """Whatever ``_wildcard_relation`` says other than "unknown" has to be true."""

    @given(pattern=_wildcard_pattern, other=_wildcard_pattern)
    def test_against_every_small_string(self, pattern, other):
        relation = _wildcard_relation(pattern, other)
        matched, other_matched = _matches(pattern), _matches(other)
        if relation == "inside":
            assert matched <= other_matched
        elif relation == "wider":
            assert other_matched < matched
        elif relation == "apart":
            assert not matched & other_matched
        else:
            assert relation == "unknown"

    @given(pattern=_wildcard_pattern)
    def test_a_pattern_is_inside_itself(self, pattern):
        assert _wildcard_relation(pattern, pattern) == "inside"


class TestMayMatchAddressTextIsSound:
    """A pattern that matches the text of an address is never said to match none."""

    @given(
        ip=st.ip_addresses()
        | st.ip_addresses(v=4).map(lambda a: ipaddress.ip_address(f"::ffff:{a}")),
        data=st.data(),
    )
    def test_pattern_made_from_an_address(self, ip, data):
        text = str(ip)
        # A pattern holds no ":" (AllowPolicy rejects it), so a wildcard stands
        # in for each one; other characters are replaced at random.
        chars = ["?" if c == ":" or data.draw(st.booleans()) else c for c in text]
        start = data.draw(st.integers(min_value=0, max_value=len(chars)))
        end = data.draw(st.integers(min_value=start, max_value=len(chars)))
        pattern = "".join(chars[:start]) + "*" + "".join(chars[end:])
        assume(":" not in pattern)

        assert fnmatch.fnmatchcase(text, pattern)
        assert _may_match_address_text(pattern) is True


# A small world for the overlap of a scope rule with a policy.  For every rule
# below there is a name or an address inside it and one outside, and a port (9)
# that no rule names.
_WORLD_NAMES = (
    "a.example.com",
    "b.example.com",
    "a.x.example.com",
    "b.x.example.com",
    "other.test",
)
_WORLD_IPV4 = ("10.1.2.3", "10.1.9.9", "10.9.9.9", "192.0.2.1", "198.51.100.1")
# A connection can name an IPv4 address in its IPv4-mapped form.
_WORLD_ADDRESSES = (
    *_WORLD_IPV4,
    *(f"::ffff:{address}" for address in _WORLD_IPV4),
    "2001:db8::1",
    "2001:db8::2",
    "2001:db9::1",
)
_WORLD_PORTS = (80, 443, 9)
_name_rules = ("a.example.com", "a.x.example.com", "*.example.com", "*.x.example.com", "other.test")
_address_rules = (
    "10.0.0.0/8",
    "10.1.0.0/16",
    "10.1.2.3",
    "192.0.2.1",
    "0.0.0.0/0",
    "[::ffff:10.0.0.0]/104",
    "[::ffff:10.1.0.0]/112",
    "[::ffff:10.1.2.3]",
    "[::ffff:0:0]/96",
    "[2001:db8::]/32",
    "[2001:db8::1]",
    "[::]/0",
)


def _with_port(rules):
    return st.builds(
        lambda rule, port: rule if port is None else f"{rule}:{port}",
        st.sampled_from(rules),
        st.sampled_from([None, 80, 443]),
    )


class TestRuleOverlapIsSound:
    """What ``_check_rule_overlap`` says other than "unknown" holds for every connection.

    A connection goes to an address, and it is known by a name if the policy let
    that name be looked up; a layer allows it by the name or by the address.  The
    localhost allowance is left out, as ``_address_rule_ports`` leaves it out.
    """

    @given(
        global_allow=st.lists(
            _with_port((*_name_rules, *_address_rules, "10.1.2.*")), min_size=1, max_size=4
        ),
        by_name=st.booleans(),
        data=st.data(),
    )
    def test_against_every_connection_of_a_small_world(self, global_allow, by_name, data):
        scope_rule = data.draw(_with_port(_name_rules if by_name else _address_rules))
        policy = AllowPolicy(global_allow, allow_localhost=False)
        scope = AllowPolicy([scope_rule], allow_localhost=False)
        overlap = policy._check_rule_overlap(scope._parsed_rules[0])

        def allowed_by_policy(name, address, port):
            return policy.is_allowed(address, port) or (
                name is not None and policy.is_allowed(name, port)
            )

        # What the scope rule allows, by its own kind of host, and for each of
        # these the connections that can be made to it under the policy.
        looked_up = [name for name in _WORLD_NAMES if policy.is_allowed(name)]
        reached = {}
        for host in _WORLD_NAMES if by_name else _WORLD_ADDRESSES:
            for port in _WORLD_PORTS:
                if not scope.is_allowed(host, port):
                    continue
                if by_name:
                    connections = [(host, a, port) for a in _WORLD_ADDRESSES if host in looked_up]
                else:
                    connections = [(name, host, port) for name in (None, *looked_up)]
                reached[host, port] = [allowed_by_policy(*c) for c in connections]

        assert reached
        if overlap == "full":
            assert all(allowed and all(allowed) for allowed in reached.values())
        elif overlap == "none":
            assert not any(any(allowed) for allowed in reached.values())
        elif overlap == "partial":
            assert any(any(allowed) for allowed in reached.values())
            assert not all(any(allowed) for allowed in reached.values())
        else:
            assert overlap == "unknown"


class TestPortRestriction:
    @given(rule_port=_port, query_port=_port)
    def test_port_must_match_for_restricted_rule(self, rule_port, query_port):
        policy = AllowPolicy([f"api.example.com:{rule_port}"], allow_localhost=False)
        assert policy.is_allowed("api.example.com", query_port) is (rule_port == query_port)

    @given(query_port=_port)
    def test_unrestricted_rule_accepts_any_port(self, query_port):
        policy = AllowPolicy(["api.example.com"], allow_localhost=False)
        assert policy.is_allowed("api.example.com", query_port) is True

    @given(rule_port=_port)
    def test_port_rule_allows_no_port_query(self, rule_port):
        # Documented behavior: port rule + no port specified -> allow.
        policy = AllowPolicy([f"api.example.com:{rule_port}"], allow_localhost=False)
        assert policy.is_allowed("api.example.com") is True


class TestMonotonicity:
    """Adding a rule to a policy can only widen the allowed set, never narrow it.

    This is the "scopes can only narrow, never widen" invariant in reverse —
    the global policy itself must be monotonic in its rule set.
    """

    @given(rule_a=_hostname, rule_b=_hostname, host=_hostname, port=_port)
    def test_adding_rule_preserves_allowed_hosts(self, rule_a, rule_b, host, port):
        narrow = AllowPolicy([rule_a], allow_localhost=False)
        wide = AllowPolicy([rule_a, rule_b], allow_localhost=False)
        if narrow.is_allowed(host, port):
            assert wide.is_allowed(host, port)


class TestWildcardSuffix:
    """``*.stripe.com`` matches exactly the hosts ending in ``.stripe.com``."""

    @given(prefix_labels=st.lists(_label, min_size=1, max_size=4))
    def test_wildcard_matches_any_prefix(self, prefix_labels):
        host = ".".join(prefix_labels) + ".stripe.com"
        policy = AllowPolicy(["*.stripe.com"], allow_localhost=False)
        assert policy.is_allowed(host) is True

    @given(host=_hostname)
    def test_wildcard_rejects_non_suffix(self, host):
        assume(not host.endswith(".stripe.com"))
        policy = AllowPolicy(["*.stripe.com"], allow_localhost=False)
        assert policy.is_allowed(host) is False


def _is_accepted(rule: str) -> bool:
    try:
        AllowPolicy([rule])
    except ValueError:
        return False
    return True


def _bracketed(addr, prefix, port, gap):
    text = f"[{addr}]"
    if prefix is not None:
        text += f"/{prefix}"
    if port is not None:
        text += f"{gap}:{port}"
    return text


def _decorate(core, port, gap, dots, upper, pad):
    text = core + "." * dots
    if port is not None:
        text = f"{text}{gap}:{port}"
    if upper:
        text = text.upper()
    return f"{pad}{text}{pad}"


_gap = st.sampled_from(["", " "])  # between the host and the port
_pattern_label = st.one_of(_label, st.sampled_from(["*", "?", "a*", "*b", "[ab]", "[!a]", "[0-9]"]))
_address_and_prefix = st.ip_addresses().flatmap(
    lambda addr: st.tuples(st.just(addr), st.one_of(st.none(), st.integers(0, addr.max_prefixlen)))
)
_rule_core = st.one_of(
    # Hostname patterns, including ones that start with an fnmatch character set.
    st.lists(_pattern_label, min_size=1, max_size=4).map(".".join),
    # Unbracketed addresses and CIDR ranges.
    _address_and_prefix.map(lambda ap: str(ap[0]) if ap[1] is None else f"{ap[0]}/{ap[1]}"),
    # Bracketed addresses and CIDR ranges, with and without a port.
    st.builds(
        lambda ap, port, gap: _bracketed(*ap, port, gap),
        _address_and_prefix,
        st.none() | _port,
        _gap,
    ),
)
# Well-formed rules in every spelling the parser normalizes (port, FQDN dots,
# case, padding), plus short strings over the syntax characters: whatever the
# parser accepts — however odd — has to survive the trip to a child process.
_accepted_rule = st.one_of(
    st.builds(
        _decorate,
        _rule_core,
        st.none() | _port,
        _gap,
        st.integers(0, 2),
        st.booleans(),
        st.sampled_from(["", " "]),
    ),
    st.text(alphabet="ab19.*?[]!:/-% ", min_size=1, max_size=10),
).filter(_is_accepted)


def _rules(policy):
    return (
        policy._exact_hosts_any_port,
        policy._exact_hosts,
        policy._exact_hosts_with_port,
        collections.Counter(policy._host_rules),
        collections.Counter(policy._network_rules),
    )


class TestSerializationRoundTrip:
    """A child process rebuilds its policy from the parent's serialized allow list.

    The rebuilt policy has to hold the same rules, and serializing it again
    has to give the identical list: locked mode compares the two lists, and
    a rule the parent accepted but the child rejects (or reads differently)
    would leave the child with a different policy than its parent.
    """

    @given(rules=st.lists(_accepted_rule, max_size=5))
    def test_serialized_rules_rebuild_the_same_policy(self, rules):
        policy = AllowPolicy(rules, allow_localhost=False)
        serialized = _serialize_allow_list(policy)

        rebuilt = AllowPolicy(serialized, allow_localhost=False)

        assert _rules(rebuilt) == _rules(policy)
        assert _serialize_allow_list(rebuilt) == serialized
