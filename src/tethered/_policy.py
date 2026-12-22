"""Pattern parsing and matching for tethered allow rules."""

from __future__ import annotations

import contextvars
import fnmatch
import ipaddress
import logging
import re
import unicodedata
from typing import NamedTuple

logger = logging.getLogger("tethered")

# Rules are tuples of primitives so that a policy is immutable all the way
# down.  The locked-mode guardian verifies the *identity* of each AllowPolicy
# slot, which says nothing about objects reachable through it: a frozen
# dataclass can still be rewritten with ``object.__setattr__``, and so can the
# attributes of an ``ipaddress`` network.  A tuple of ints and strings cannot.


class _HostRule(NamedTuple):
    """A parsed allow rule for hostname matching."""

    pattern: str  # lowercase, e.g. "*.stripe.com" or "api.example.com"
    port: int | None  # None means any port


class _NetworkRule(NamedTuple):
    """A parsed allow rule for CIDR matching, held as integers."""

    version: int  # 4 or 6
    net: int  # network address
    mask: int  # netmask
    prefixlen: int
    port: int | None  # None means any port

    @classmethod
    def from_network(
        cls,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
        port: int | None,
    ) -> _NetworkRule:
        return cls(
            network.version,
            int(network.network_address),
            int(network.netmask),
            network.prefixlen,
            port,
        )

    @property
    def network(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        """The network as an ``ipaddress`` object, rebuilt on every access.

        For serialization, tests and the scope-overlap check of a scope's own
        range rule — matching works on the integer fields and never comes
        through here.
        """
        if self.version == 4:
            return ipaddress.IPv4Network((self.net, self.prefixlen))
        return ipaddress.IPv6Network((self.net, self.prefixlen))


def _could_be_ip(host: str) -> bool:
    """Fast heuristic: could ``host`` be an IP address?

    IPv4 starts with a digit. IPv6 contains ``:`` and starts with a hex
    digit or ``:``.  A host that holds a ``%`` is none: a scope ID has been
    taken off by then (:func:`_strip_scope_id`), so the ``%`` belongs to
    something that is not an address, and ``ipaddress`` would accept any text
    behind it.
    """
    if not host:
        return False
    c = host[0]
    if c.isdigit() or c == ":":
        return "%" not in host
    return ":" in host and c in "abcdefABCDEF" and "%" not in host


def _validate_port(port: int) -> int:
    """Validate that a port number is in the valid range 0-65535."""
    if not 0 <= port <= 65535:
        msg = f"Port {port} is out of valid range 0-65535"
        raise ValueError(msg)
    return port


class AllowPolicy:
    """Immutable policy object built from an allow list.

    Thread-safe to read from multiple threads after construction.

    Every slot holds a ``bool``, ``frozenset`` or ``tuple`` whose contents
    are strings, integers and tuples of those — nothing with an attribute
    that could be reassigned after the fact.
    """

    __slots__ = (
        "_allow_localhost",
        "_exact_hosts",
        "_exact_hosts_any_port",
        "_exact_hosts_with_port",
        "_host_rule_fields",
        "_host_rules",
        "_network_rule_fields",
        "_network_rules",
        "_parsed_rules",
    )

    def __init__(self, allow: list[str], *, allow_localhost: bool = True) -> None:
        self._allow_localhost = allow_localhost

        # One parsed rule per allow-list entry, in the order given.
        parsed_rules: list[_HostRule | _NetworkRule] = []

        for raw in allow:
            rule = raw.strip().lower()
            if not rule.isascii():
                rule = unicodedata.normalize("NFC", rule)
                rule = rule.translate(_FULLWIDTH_DOT_TABLE)

            # Reject empty/whitespace-only rules
            if not rule:
                msg = f"allow rule {raw!r} is empty or whitespace-only"
                raise ValueError(msg)

            # Reject URLs — a common mistake (should be hostname, not URL)
            if "://" in rule:
                msg = (
                    f"allow rule {raw!r} looks like a URL. "
                    f"Use a hostname pattern instead (e.g. 'api.stripe.com:443', "
                    f"not 'https://api.stripe.com:443')."
                )
                raise ValueError(msg)

            port: int | None = None

            # Bracketed IP: [::1], [2001:db8::1]:443, [2001:db8::]/32[:443].
            # Brackets that do not hold an IP address are an fnmatch character
            # set ("[ab].example.com:443") and take the hostname path below.
            if rule.startswith("["):
                bracketed = _parse_bracketed_ip(rule, raw)
                if bracketed is not None:
                    parsed_rules.append(_NetworkRule.from_network(*bracketed))
                    continue

            if _has_port_suffix(rule):
                rule_part, port_str = rule.rsplit(":", 1)
                port = _validate_port(int(port_str))
                rule = rule_part.rstrip()  # "HOST :PORT" is "HOST:PORT"

            # Strip exactly one trailing dot (FQDN form) from the host part.
            # This runs after the port split so that "api.example.com.:443"
            # normalizes the same way "api.example.com." does.  The rstrip
            # keeps the result free of outer whitespace, like the initial
            # strip() does, so a serialized rule re-parses unchanged.
            if rule.endswith("."):
                rule = rule[:-1].rstrip()

            if not rule:
                msg = f"allow rule {raw!r} has no host. Use 'HOST' or 'HOST:PORT'."
                raise ValueError(msg)

            # "<broadcast>" is no name: CPython makes the address
            # 255.255.255.255 of that host without a lookup, and a connection
            # to it is checked as that address.  A rule that names the host
            # the way the call does means the address too.
            if rule == "<broadcast>":
                rule = "255.255.255.255"

            # Try to parse as CIDR network or IP address
            try:
                network = ipaddress.ip_network(rule, strict=False)
                parsed_rules.append(_NetworkRule.from_network(network, port))
                continue
            except ValueError:
                pass

            # A hostname never contains ":".  What is left here is a malformed
            # port ("host:abc", "host:-1", "host:"), a mistyped IPv6 address
            # or CIDR, or a wildcard over the *text* of IPv6 addresses.  The
            # first two would be rules that can never match; the last one
            # depends on how str() formats an address and is what CIDR rules
            # are for.  Reject them all instead of keeping such a rule.
            if ":" in rule:
                msg = (
                    f"allow rule {raw!r} is not a valid HOST:PORT rule, IP address or "
                    f"CIDR range. A port must be a number in the range 0-65535 "
                    f"(e.g. 'api.stripe.com:443'). Write an IPv6 address with a port or "
                    f"prefix as '[ADDR]:PORT', '[ADDR]/PREFIX' or '[ADDR]/PREFIX:PORT' "
                    f"(e.g. '[2001:db8::1]:443'), and an IPv6 range in CIDR notation "
                    f"(e.g. '2001:db8::/32')."
                )
                raise ValueError(msg)

            # An fnmatch character set ("[seq]", "[!seq]") matches like a
            # wildcard, so stand "?" in for each one when judging what the
            # pattern is made of.
            shape = _CHAR_SET_RE.sub("?", rule) if "[" in rule else rule

            # Reject overly broad wildcards — the host portion (without port)
            # must contain at least one literal character that isn't a wildcard
            # or dot. Patterns like *, *.*, *?*, ?*, *[!/] match all destinations.
            # Patterns with only ? or character sets (like ???.??) are allowed
            # because each matches exactly one character — they are bounded,
            # not open-ended.
            if "*" in shape and all(c in "*?." for c in shape):
                msg = (
                    f"allow rule {raw!r} matches ALL destinations, "
                    f"which disables egress control entirely. "
                    f"Use specific hostname patterns instead "
                    f"(e.g. '*.stripe.com:443')."
                )
                raise ValueError(msg)

            # It's a hostname pattern
            host_rule = _HostRule(pattern=rule, port=port)
            parsed_rules.append(host_rule)

            # An address-shaped wildcard ("10.*", "192.0.2.*") is still an
            # fnmatch pattern over text: it also allows "10.attacker.example".
            if ("*" in shape or "?" in shape) and _ADDRESS_SHAPED_RE.fullmatch(shape):
                _warn_address_shaped_wildcard(raw, host_rule)
            else:
                _warn_if_never_matching(shape, raw, host_rule)

        # Split exact-match hostname rules from wildcard rules for O(1) lookup.
        exact_any_port: set[str] = set()
        exact_with_port: set[tuple[str, int]] = set()
        exact_hosts_with_port: set[str] = set()
        wildcard_rules: list[_HostRule] = []
        network_rules: list[_NetworkRule] = []
        for rule_obj in parsed_rules:
            if isinstance(rule_obj, _NetworkRule):
                network_rules.append(rule_obj)
                continue
            pattern, rule_port = rule_obj
            if _is_wildcard_pattern(pattern):
                wildcard_rules.append(rule_obj)
            elif rule_port is None:
                exact_any_port.add(pattern)
            else:
                exact_with_port.add((pattern, rule_port))
                exact_hosts_with_port.add(pattern)

        self._exact_hosts_any_port: frozenset[str] = frozenset(exact_any_port)
        self._exact_hosts: frozenset[tuple[str, int]] = frozenset(exact_with_port)
        self._exact_hosts_with_port: frozenset[str] = frozenset(exact_hosts_with_port)
        self._host_rules: tuple[_HostRule, ...] = tuple(wildcard_rules)
        self._network_rules: tuple[_NetworkRule, ...] = tuple(network_rules)
        # Every rule again, as parsed and in allow-list order.  Matching never
        # reads this: it lets the scope-overlap check pair each rule with the
        # text the user wrote without parsing that text a second time.
        self._parsed_rules: tuple[_HostRule | _NetworkRule, ...] = tuple(parsed_rules)
        # Plain-tuple copies of the rule fields, which is what the matching
        # methods read.  Unpacking an exact tuple looks nothing up on the rule
        # classes, so whatever is patched onto _HostRule or _NetworkRule (a
        # field, ``network``, ``__iter__``) cannot change a decision.  CPython
        # also unpacks exact tuples faster than instances of a tuple subclass.
        self._host_rule_fields: tuple[tuple[str, int | None], ...] = tuple(
            (r.pattern, r.port) for r in wildcard_rules
        )
        self._network_rule_fields: tuple[tuple[int, int, int, int | None], ...] = tuple(
            (r.version, r.net, r.mask, r.port) for r in network_rules
        )

    def _has_any_port_rule(self, host: str, *, _normalized: bool = False) -> bool:
        """Check if a host has a port-unrestricted rule (exact or wildcard or CIDR)."""
        host_lower = host if _normalized else _normalize_host(host)
        if host_lower in self._exact_hosts_any_port:
            return True
        for pattern, rule_port in self._host_rule_fields:
            if rule_port is None and fnmatch.fnmatchcase(host_lower, pattern):
                return True
        if _could_be_ip(host_lower):
            try:
                ip = ipaddress.ip_address(host_lower)
                ip_version = ip.version
                ip_int = int(ip)
                for version, net, mask, rule_port in self._network_rule_fields:
                    if rule_port is None and version == ip_version and ip_int & mask == net:
                        return True
            except ValueError:
                pass
        return False

    def is_allowed(self, host: str, port: int | None = None, *, _normalized: bool = False) -> bool:
        """Check if a host:port combination is allowed."""
        host_lower = host if _normalized else _normalize_host(host)

        if _has_invalid_hostname_chars(host_lower):
            return False

        if self._allow_localhost and _is_localhost(host_lower):
            return True

        if _could_be_ip(host_lower):
            try:
                ip = ipaddress.ip_address(host_lower)
                return self._check_ip(ip, port)
            except ValueError:
                pass

        return self._check_hostname(host_lower, port)

    def _check_hostname(self, hostname: str, port: int | None) -> bool:
        """Match hostname against host rules."""
        # O(1) exact-match check first
        if hostname in self._exact_hosts_any_port:
            return True
        if port is not None and (hostname, port) in self._exact_hosts:
            return True
        # Port rule with no port provided: allow (same as rule.port is not None and port is None)
        if port is None and hostname in self._exact_hosts_with_port:
            return True
        # Fall through to wildcard rules
        for pattern, rule_port in self._host_rule_fields:
            if rule_port is not None and port is not None and rule_port != port:
                continue
            if fnmatch.fnmatchcase(hostname, pattern):
                return True
        return False

    def _check_ip(
        self,
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
        port: int | None,
    ) -> bool:
        """Match IP against network rules and literal IP host rules."""
        ipv4_mapped: ipaddress.IPv4Address | None = None
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ipv4_mapped = ip.ipv4_mapped

        # Check CIDR network rules.  An address is inside a network of its own
        # family when its masked integer equals the network address — the test
        # ``ipaddress`` itself applies.  An IPv4-mapped IPv6 address is checked
        # against IPv4 networks as well, through the IPv4 address it embeds.
        ip_version = ip.version
        ip_int = int(ip)
        mapped_int = int(ipv4_mapped) if ipv4_mapped is not None else None
        for version, net, mask, rule_port in self._network_rule_fields:
            if rule_port is not None and port is not None and rule_port != port:
                continue
            if version == ip_version:
                if ip_int & mask == net:
                    return True
            elif mapped_int is not None and mapped_int & mask == net:
                return True

        # Check wildcard host rules (e.g. "192.0.2.*")
        ip_str = str(ip)
        mapped_str = str(ipv4_mapped) if ipv4_mapped is not None else None
        for pattern, rule_port in self._host_rule_fields:
            if rule_port is not None and port is not None and rule_port != port:
                continue
            if fnmatch.fnmatchcase(ip_str, pattern):
                return True
            if mapped_str is not None and fnmatch.fnmatchcase(mapped_str, pattern):
                return True

        return False

    def _check_rule_overlap(self, rule: _HostRule | _NetworkRule) -> str:
        """Check how one rule of a scope overlaps with this policy.

        ``rule`` is an entry of the scope policy's ``_parsed_rules``, so it is
        judged as ``AllowPolicy`` parsed it — the rule text is not read again.

        Returns:
            "none" — no connection can satisfy both the rule and this policy.
            "partial" — some overlap, but the rule is broader than this policy.
            "full" — this policy allows everything the rule allows.
            "unknown" — none of these is certain.  Two wildcard patterns, or
                a pattern and a range of addresses, cannot always be compared
                from their text, and a guess would be reported to the user as
                a fact.  Nor can a hostname and an address: each layer allows
                a connection by any name known for its address or by the
                address itself, so one can go by the name and the other by the
                address that name resolved to.
        """
        if isinstance(rule, _NetworkRule):
            version, net, mask, prefixlen, port = rule
            # A network rule of this policy that contains the scope rule's
            # network, on that rule's port or on any port, covers it.  An IPv4
            # rule also contains the IPv4-mapped forms of its addresses.  No
            # IPv6 rule covers an IPv4 one: it allows none of the addresses
            # that are not written in the mapped form.
            for rule_version, rule_net, rule_mask, rule_port in self._network_rule_fields:
                if rule_version != version:
                    if version == 4:
                        continue
                    rule_net |= _IPV4_MAPPED_NET
                    rule_mask |= _IPV4_MAPPED_MASK
                if (
                    rule_mask <= mask
                    and net & rule_mask == rule_net
                    and (rule_port is None or rule_port == port)
                ):
                    return "full"
            if prefixlen < (32 if version == 4 else 128):
                # A range that no single network rule covers: partial or no
                # overlap, as far as network rules go.  The localhost allowance
                # and wildcards over address text ("192.0.2.*") allow addresses
                # too, and how much of the range they allow is not worked out.
                if (self._allow_localhost and _touches_localhost(version, net, mask)) or any(
                    _may_match_address_text(pattern) for pattern, _ in self._host_rule_fields
                ):
                    return "unknown"
                overlap = self._check_cidr_overlap(rule.network, port)
                return self._unless_reached_by(self._hostname_rule_ports(), overlap, port)
            # A single address is one destination, like an exact hostname.  A
            # wildcard over address text ("192.0.2.*"), the localhost allowance
            # or the IPv4 address inside an IPv4-mapped one can still allow it.
            host = str(ipaddress.IPv4Address(net) if version == 4 else ipaddress.IPv6Address(net))
        else:
            host, port = rule
            if host in self._exact_hosts_any_port or (host, port) in self._exact_hosts:
                return "full"  # an exact host listed as it is, on that port or on any port
            if _is_wildcard_pattern(host):
                return self._check_wildcard_overlap(host, port)

        # One destination, in the normalized form that matching compares.
        if port is not None:
            if self.is_allowed(host, port, _normalized=True):
                return "full"
        elif self._has_any_port_rule(host, _normalized=True) or (
            self._allow_localhost and _is_localhost(host)
        ):
            return "full"
        # Allowed without a port but by no any-port rule: on some ports only.
        on_some_port = self.is_allowed(host, _normalized=True)
        overlap = "partial" if port is None and on_some_port else "none"
        if isinstance(rule, _NetworkRule):
            if version == 4 and self.is_allowed(f"::ffff:{host}", port, _normalized=True):
                # The rule allows the address in its IPv4-mapped form as well,
                # and in that form an IPv6 rule of this policy allows it.
                overlap = "partial"
            return self._unless_reached_by(self._hostname_rule_ports(), overlap, port)
        if on_some_port:
            return self._unless_reached_by(self._address_rule_ports(), overlap, port)
        # This policy refuses to look the name up, whatever the port, so no
        # connection is ever known by it.
        return overlap

    def _hostname_rule_ports(self) -> set[int | None]:
        """The ports of this policy's hostname rules; ``None`` stands for any port."""
        ports: set[int | None] = {port for _, port in self._exact_hosts}
        ports.update(port for _, port in self._host_rule_fields)
        if self._exact_hosts_any_port:
            ports.add(None)
        return ports

    def _address_rule_ports(self) -> set[int | None]:
        """The ports on which this policy allows addresses; ``None`` stands for any port.

        Network rules, and wildcards over address text ("192.0.2.*").  The
        localhost allowance is left out: it is on by default, and counting it
        would leave nothing to say about the ports of any hostname rule, for
        the sake of names that resolve to a loopback address.
        """
        return {port for _, _, _, port in self._network_rule_fields} | {
            port for pattern, port in self._host_rule_fields if _may_match_address_text(pattern)
        }

    @staticmethod
    def _unless_reached_by(ports: set[int | None], overlap: str, port: int | None) -> str:
        """Return ``overlap``, or "unknown" where rules of the other kind can change it.

        ``ports`` are the ports of the rules by which this policy can allow the
        scope rule's connections on another ground than the one ``overlap`` was
        worked out from: by a hostname for an address rule, by the address for
        a hostname rule.  "none" is certain only if no such rule shares a port
        with the scope rule, "partial" only if none is open to all its ports.
        "full" stands.
        """
        if overlap == "full" or not ports:
            return overlap
        if None in ports or port in ports or (overlap == "none" and port is None):
            return "unknown"
        return overlap

    def _check_wildcard_overlap(self, pattern: str, port: int | None) -> str:
        """Check how a wildcard scope rule overlaps with this policy.

        Returns:
            "none" — no connection can satisfy both (dead rule or disjoint ports).
            "partial" — some overlap but the scope is broader (on hostnames, port, or both).
            "full" — a wildcard rule of this policy is sure to cover the scope rule:
                the same pattern, or "*" + text that the scope pattern ends with,
                on the same port or on any port.
            "unknown" — a rule of this policy may overlap the scope rule in a
                way that cannot be told from the two patterns (see
                ``_wildcard_relation``), or the pattern may match the text of
                an address that a network rule or the localhost allowance
                covers, or a hostname that both match may lead to an address
                that an address rule of this policy allows on the port.  Short
                of "full", that leaves nothing certain.
        """

        def _ports_overlap(global_port: int | None) -> bool:
            if port is None or global_port is None:
                return True
            return port == global_port

        # Best result across all global rules: full > partial > none
        best = "none"
        # Set when a rule may overlap the scope rule in a way that is not
        # worked out here: nothing short of "full" is certain then.
        unsure = False
        # A hostname that both rules match can be looked up, whatever the port
        # of this policy's rule, and an address rule can allow where it leads.
        # Set when that may hold for all hostnames of the scope rule, and when
        # it holds for some, which leaves "partial" as it is.
        all_looked_up = some_looked_up = False

        # Check global wildcard rules.  One that matches every hostname of the
        # scope rule is "full" on the scope rule's port or on any port, and
        # "partial" when only the scope rule is open to all ports.
        for rule_pattern, rule_port in self._host_rule_fields:
            relation = _wildcard_relation(pattern, rule_pattern)
            if relation == "apart":
                continue
            if not _ports_overlap(rule_port):
                # No connection satisfies both rules, by the name at least.
                if relation == "wider":
                    some_looked_up = True
                else:
                    all_looked_up = True
            elif relation == "inside":
                if rule_port is None or rule_port == port:
                    return "full"
                best = "partial"
                all_looked_up = True
            elif relation == "wider":
                best = "partial"
            else:
                unsure = True

        # Check exact hostnames — a wildcard matching an exact host is always
        # "partial" at best because the wildcard covers more hosts
        for hostname in self._exact_hosts_any_port:
            if fnmatch.fnmatchcase(hostname, pattern):
                best = "partial"
                break
        for hostname, rule_port in self._exact_hosts:
            if fnmatch.fnmatchcase(hostname, pattern):
                if _ports_overlap(rule_port):
                    best = "partial"
                    break
                some_looked_up = True
        if all_looked_up or (some_looked_up and best == "none"):
            best = self._unless_reached_by(self._address_rule_ports(), best, port)

        # A pattern is matched against the text of an address as well, and
        # nothing above compares it with this policy's network rules or with
        # its localhost allowance.
        if (
            (self._network_rule_fields or self._allow_localhost)
            and _may_match_address_text(pattern)
        ) or (self._allow_localhost and fnmatch.fnmatchcase("localhost", pattern)):
            unsure = True

        return "unknown" if unsure else best

    def _check_cidr_overlap(
        self,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
        port: int | None,
    ) -> str:
        """Check how a CIDR scope rule overlaps with this policy.

        An IPv4 network counts with the IPv4-mapped forms of its addresses, on
        either side, because ``_check_ip`` matches those against IPv4 rules.

        Returns:
            "none" — no network rule in this policy overlaps.
            "partial" — overlaps but the scope CIDR is broader.
            "full" — an identical or wider CIDR exists in this policy.
        """
        best = "none"
        version = network.version
        net = int(network.network_address)
        mask = int(network.netmask)
        for rule_version, rule_net, rule_mask, rule_port in self._network_rule_fields:
            scope_net, scope_mask = net, mask
            if rule_version != version:
                # An IPv4 and an IPv6 block meet in the IPv4-mapped addresses.
                if version == 4:
                    scope_net, scope_mask = net | _IPV4_MAPPED_NET, mask | _IPV4_MAPPED_MASK
                else:
                    rule_net, rule_mask = rule_net | _IPV4_MAPPED_NET, rule_mask | _IPV4_MAPPED_MASK
            # Two CIDR blocks of one family overlap exactly when they agree on
            # every bit of the shorter prefix — the bits both netmasks keep.
            # (Integers again: rebuilding rule.network for every rule on every
            # scope() would cost far more than this comparison.)
            if (scope_net ^ rule_net) & scope_mask & rule_mask:
                continue
            # Networks overlap — check port compatibility
            if port is not None and rule_port is not None and port != rule_port:
                continue  # disjoint ports on this rule — try the next one
            # (An IPv6 rule covers no IPv4 network: see _check_rule_overlap.)
            if scope_mask >= rule_mask and version >= rule_version and port == rule_port:
                return "full"
            best = "partial"
        return best


# The IPv4-mapped IPv6 addresses, ::ffff:0:0/96, as a network address and a
# netmask: ORed with those of an IPv4 network, they give the network of the
# mapped forms of its addresses.
_IPV4_MAPPED_NET = 0xFFFF << 32
_IPV4_MAPPED_MASK = ((1 << 96) - 1) << 32

_FULLWIDTH_DOT_TABLE = str.maketrans(
    {
        "\uff0e": ".",  # Fullwidth full stop
        "\u3002": ".",  # Ideographic full stop
        "\uff61": ".",  # Halfwidth ideographic full stop
    }
)


def _strip_scope_id(host: str) -> str:
    """Return an IPv6 address without its scope ID (``fe80::1%eth0`` -> ``fe80::1``).

    Any other text comes back as it is, and is a hostname to the last
    character.  The resolver is given the whole of it, and one that finds no
    IPv6 address in front of the ``%`` can send all of it to a name server, as
    musl does: ``localhost%:x.evil.test`` and ``127.0.0.1%x.evil.test`` lead
    wherever the owner of ``evil.test`` says.  Text dropped here would be
    judged as another destination than the one it reaches.

    ``host`` has to be the text the resolver gets, before whitespace is
    stripped from it: with a space in front it is no address to the resolver.
    Neither is one with a scope ID that is not ASCII, which CPython's IDNA
    encoding rewrites from the start of the label (``xn--::1%-...``).
    """
    if host.isascii():
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return host
        return host.partition("%")[0]
    return host


def _normalize_host(host: str) -> str:
    """Normalize a hostname or IP for consistent matching."""
    h = host.lower()
    # Whitespace around a host with a "%" stays, and no rule allows a host with
    # whitespace: without it, " ::1%x" would read as an address.
    h = _strip_scope_id(h) if "%" in h else h.strip()
    # Fast path: skip Unicode normalization for pure-ASCII hostnames
    # (the vast majority in practice). isascii() is O(1) in CPython.
    if not h.isascii():
        # Unicode NFC normalization — ensures equivalent codepoint sequences
        # (e.g. "café" NFC vs NFD) compare equal.
        h = unicodedata.normalize("NFC", h)
        # Normalize fullwidth/ideographic dots to ASCII dots — some IDNA
        # implementations treat these as label separators.
        h = h.translate(_FULLWIDTH_DOT_TABLE)
    # Strip exactly one trailing dot from FQDNs (e.g. "api.stripe.com." -> "api.stripe.com")
    if h.endswith(".") and not _is_ip_like(h):
        # Re-strip: the dot can hide whitespace the initial strip() could not
        # reach ("host\r." -> "host\r").
        h = h[:-1].rstrip()
    return h


# Control chars (\x00-\x1f), space (\x20), and DEL (\x7f).
_INVALID_ASCII_HOST_RE = re.compile(r"[\x00-\x20\x7f]")


def _has_invalid_hostname_chars(host: str) -> bool:
    """Reject malformed hosts with control characters, whitespace, or invisible Unicode."""
    if host.isascii():
        return _INVALID_ASCII_HOST_RE.search(host) is not None
    for ch in host:
        if ch.isspace() or ord(ch) < 32 or ord(ch) == 127:
            return True
        if ord(ch) > 127 and unicodedata.category(ch) in ("Cf", "Cc", "Cs", "Co", "Cn"):
            return True
    return False


def _is_ip_like(host: str) -> bool:
    """Quick check if host looks like an IP (for normalize, not authoritative)."""
    stripped = host.rstrip(".")
    if not _could_be_ip(stripped):
        return False
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def _is_wildcard_pattern(pattern: str) -> bool:
    """Return True for a hostname pattern that ``fnmatch`` has to match.

    "*", "?" or a character set ("[seq]"); anything else is an exact hostname
    and is looked up in a set.
    """
    return "*" in pattern or "?" in pattern or "[" in pattern


def _is_suffix_wildcard(pattern: str) -> bool:
    """Return True for "*" followed by literal text, such as "*.example.com".

    Such a pattern matches exactly the hostnames that end with the text, and
    with them every hostname of a pattern that ends with the text itself: the
    text holds no "[" or "]", so there it cannot be the inside of a character
    set and is literal too.
    """
    text = pattern[1:]
    return pattern.startswith("*") and not _is_wildcard_pattern(text) and "]" not in text


def _literal_ends(pattern: str) -> tuple[str, str]:
    """Return text that every match of a wildcard pattern starts and ends with.

    The text before the first "*", "?" or "[", and the text after the last
    "*", "?" or "]".  A bracket that is not part of a character set is literal
    and only makes an end shorter than it could be, never wrong.
    """
    start = min(i for i in (pattern.find("*"), pattern.find("?"), pattern.find("[")) if i >= 0)
    end = max(pattern.rfind("*"), pattern.rfind("?"), pattern.rfind("]"))
    return pattern[:start], pattern[end + 1 :]


def _wildcard_relation(pattern: str, other: str) -> str:
    """Say how the hostnames of wildcard ``pattern`` relate to those of wildcard ``other``.

    Only what is certain is said:
        "inside" — ``other`` matches every hostname ``pattern`` matches.
        "wider" — ``pattern`` matches every hostname of ``other``, and more.
        "apart" — no hostname matches both.
        "unknown" — anything else.  Deciding it would take comparing the two
            patterns as automata; the shapes handled here ("*" + text, and
            patterns that must start or end differently) are the ones that
            allow lists are made of.
    """
    if pattern == other:
        return "inside"
    if _is_suffix_wildcard(other):
        text = other[1:]
        if pattern.endswith(text):
            return "inside"  # every match ends with the text ``other`` asks for
        if _is_suffix_wildcard(pattern) and text.endswith(pattern[1:]):
            return "wider"  # ``other`` asks for a longer ending than ``pattern``
    start, end = _literal_ends(pattern)
    other_start, other_end = _literal_ends(other)
    if not (start.startswith(other_start) or other_start.startswith(start)):
        return "apart"
    if not (end.endswith(other_end) or other_end.endswith(end)):
        return "apart"
    return "unknown"


_HEX_DIGITS = frozenset("0123456789abcdef")
_DIGITS_AND_DOTS = frozenset("0123456789.")


def _may_match_address_text(pattern: str) -> bool:
    """Return False only for a wildcard pattern that matches no IP address text.

    Address text is what ``str()`` gives for an address: digits and dots for
    IPv4; hex digits and colons for IPv6, where an IPv4-mapped address can end
    in dotted digits.  A pattern holds no ":" itself, so only a wildcard can
    match one.  Its literal characters therefore have to be hex digits up to
    its first literal dot, and digits or dots after it.  A character set
    counts as a wildcard, which errs toward True.
    """
    shape = _CHAR_SET_RE.sub("?", pattern) if "[" in pattern else pattern
    before_dot, _, after_dot = shape.replace("*", "").replace("?", "").partition(".")
    return _HEX_DIGITS.issuperset(before_dot) and _DIGITS_AND_DOTS.issuperset(after_dot)


# What _is_localhost() accepts, as (version, network address, netmask): the
# loopback and unspecified addresses, and their IPv4-mapped IPv6 forms.
_LOCALHOST_NETWORKS = tuple(
    (network.version, int(network.network_address), int(network.netmask))
    for network in map(
        ipaddress.ip_network,
        (
            "127.0.0.0/8",
            "0.0.0.0/32",  # nosec B104
            "::1/128",
            "::/128",
            "::ffff:127.0.0.0/104",
            "::ffff:0.0.0.0/128",
        ),
    )
)


def _touches_localhost(version: int, net: int, mask: int) -> bool:
    """Return True if the network holds, or lies within, addresses that count as localhost."""
    return any(
        version == local_version and not (net ^ local_net) & mask & local_mask
        for local_version, local_net, local_mask in _LOCALHOST_NETWORKS
    )


# An fnmatch character set: "[seq]" or "[!seq]", where a "]" directly after
# the opening bracket (or after "!") is a member rather than the end.  For
# malformed input ("[]", "[!]") this errs toward calling literal text a set,
# which only makes the checks built on it stricter.
_CHAR_SET_RE = re.compile(r"\[!?\]?[^\]]*\]")

# A wildcard pattern (character sets already replaced by "?") made only of
# digits, dots and wildcards — it reads like an IP address range.
_ADDRESS_SHAPED_RE = re.compile(r"[.*?]*[0-9][0-9.*?]*")

# Rules already warned about (address-shaped wildcards, rules that match
# nothing).  ``scope()`` builds an ``AllowPolicy`` on every use, so each
# distinct rule is reported once per process; the cap bounds the set when rule
# strings are generated dynamically.  Rules and not the text they were written
# as: a child gets the rules of its parent in another spelling.
_WARNED_RULES: set[_HostRule] = set()
_WARNED_RULES_MAX = 256

# Set while the startup bootstrap (``_autoactivate``) rebuilds a policy or a
# scope that this interpreter inherits.  Whoever wrote its rules has been
# warned about them where they were written: they are noted here as if they
# had been reported, so that the application's own call with the same rules
# says nothing either.
_inheriting: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "tethered_inheriting", default=False
)


def _first_warning_about(rule: _HostRule) -> bool:
    """Return True once per rule, and note that it has been warned about."""
    if rule in _WARNED_RULES or len(_WARNED_RULES) >= _WARNED_RULES_MAX:
        return False
    _WARNED_RULES.add(rule)
    return not _inheriting.get()


def _warn_if_never_matching(shape: str, raw: str, rule: _HostRule) -> None:
    """Warn, once per rule, about a hostname rule with text no hostname has.

    ``shape`` is the rule's host with every character set replaced by "?",
    ``raw`` the text the user wrote.  The rule is kept, not rejected: it
    allows nothing, and a deployment that has one keeps starting.
    """
    if "/" in shape:
        culprit = "'/'"
    elif "@" in shape:
        culprit = "'@'"
    elif _has_invalid_hostname_chars(shape):
        culprit = "whitespace or an invisible character"
    else:
        return
    if _first_warning_about(rule):
        logger.warning(
            "tethered: allow rule %r matches nothing: no host name contains %s. Write "
            "each host as a rule of its own, as HOST or HOST:PORT, without the path or "
            "the user name of a URL (e.g. 'api.example.com:443'), and an address range "
            "with a valid prefix length (e.g. '10.0.0.0/8').",
            raw,
            culprit,
        )


def _warn_address_shaped_wildcard(raw: str, rule: _HostRule) -> None:
    """Warn, once per rule, that an address-shaped wildcard is not a range."""
    if not _first_warning_about(rule):
        return
    logger.warning(
        "tethered: allow rule %r looks like an IP address range but is a wildcard "
        "pattern matched as text — it also allows every hostname that fits the "
        "pattern (the way '10.*' allows '10.attacker.example'). Use CIDR notation "
        "(e.g. '10.0.0.0/8') to allow an address range.",
        raw,
    )


def _parse_bracketed_ip(
    rule: str, raw: str
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, int | None] | None:
    """Parse ``[ADDR]``, ``[ADDR]:PORT``, ``[ADDR]/PREFIX`` or ``[ADDR]/PREFIX:PORT``.

    Returns ``None`` when the text inside the brackets is not an IP address:
    the rule is then an ordinary hostname pattern that starts with an
    ``fnmatch`` character set.  Once the brackets do hold an IP address the
    whole rule has to be well-formed — trailing text and malformed ports
    raise ``ValueError`` instead of being dropped, because dropping a port
    silently widens the rule to every port.
    """
    bracket_end = rule.find("]")
    if bracket_end == -1:
        return None
    addr = rule[1:bracket_end]
    try:
        ipaddress.ip_address(addr)
    except ValueError:
        return None

    # What follows the bracket is "", "/PREFIX", ":PORT" or "/PREFIX:PORT".
    remainder = rule[bracket_end + 1 :]
    prefix, colon, port_str = remainder.partition(":")
    prefix = prefix.rstrip()  # "[ADDR] :PORT" is "[ADDR]:PORT"
    if prefix and not prefix.startswith("/"):
        msg = (
            f"allow rule {raw!r} has unexpected text {remainder!r} after ']'. "
            f"Use '[ADDR]', '[ADDR]:PORT', '[ADDR]/PREFIX' or '[ADDR]/PREFIX:PORT' "
            f"(e.g. '[2001:db8::1]:443')."
        )
        raise ValueError(msg)

    port: int | None = None
    if colon:
        if not (port_str.isascii() and port_str.isdigit()):
            msg = (
                f"allow rule {raw!r} has an invalid port {port_str!r}. "
                f"A port must be a number in the range 0-65535 (e.g. '[2001:db8::1]:443')."
            )
            raise ValueError(msg)
        port = _validate_port(int(port_str))

    try:
        network = ipaddress.ip_network(addr + prefix, strict=False)
    except ValueError:
        msg = (
            f"allow rule {raw!r} has an invalid network prefix {prefix[1:]!r} "
            f"(e.g. '[2001:db8::]/32')."
        )
        raise ValueError(msg) from None
    return network, port


def _has_port_suffix(rule: str) -> bool:
    """Check if rule ends with :PORT (not part of IPv6 or CIDR)."""
    if ":" not in rule:
        return False
    last_colon = rule.rfind(":")
    after = rule[last_colon + 1 :]
    if not after.isascii() or not after.isdigit():
        return False
    before = rule[:last_colon]
    # Multiple colons means IPv6 -- no port suffix
    return ":" not in before


def _is_localhost(host: str) -> bool:
    """Check if host is a localhost/loopback address.

    Note: ``0.0.0.0`` and ``::`` (INADDR_ANY / IN6ADDR_ANY) are treated as
    localhost because ``connect()`` to these addresses reaches the local
    machine on Linux and Windows.  This is a deliberate convenience for the
    common bind-address case, but these are *not* true loopback addresses.
    """
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "::"):  # nosec B104
        return True
    if not _could_be_ip(host):
        return False
    # Fast reject for non-localhost IPv4: all loopback is 127.0.0.0/8 and the
    # only unspecified address is 0.0.0.0 (already in the set above).  IPv6
    # always contains ":" and bypasses this check.
    c = host[0]
    if c.isdigit() and ":" not in host and not (host.startswith("127.") or host.startswith("0.")):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_unspecified:
            return True
        # IPv4-mapped IPv6 loopback/unspecified (::ffff:127.0.0.1, ::ffff:0.0.0.0)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback or ip.ipv4_mapped.is_unspecified
        return False
    except ValueError:
        return False
