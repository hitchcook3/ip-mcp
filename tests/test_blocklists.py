from ip_intel_mcp.blocklists import CIDRSet, parse_cidrs

NETSET = """# # firehol_level1 # # ipv4 hash:net ipset
# comments and blanks ignored
1.2.3.0/24
5.6.7.0/24
; not a network, skipped
bogus-line
"""

DROP = """; Spamhaus DROP List
1.2.3.0/24 ; SBL123
9.9.9.9 ;
"""

PLAIN = """171.25.193.25
80.67.167.81
"""


def test_parse_netset():
    nets = parse_cidrs(NETSET)
    assert str(nets[0]) == "1.2.3.0/24"
    assert str(nets[1]) == "5.6.7.0/24"
    assert len(nets) == 2


def test_parse_drop():
    nets = parse_cidrs(DROP)
    assert "1.2.3.0/24" in {str(n) for n in nets}
    assert "9.9.9.9/32" in {str(n) for n in nets}


def test_parse_plain_ips():
    nets = parse_cidrs(PLAIN)
    assert {str(n) for n in nets} == {"171.25.193.25/32", "80.67.167.81/32"}


def test_cidr_set_lookup():
    s = CIDRSet()
    s.add(parse_cidrs("185.220.101.0/24")[0], "tor_exits")
    s.add(parse_cidrs("1.2.3.4")[0], "spamhaus_drop")
    s.build()
    assert s.lookup("185.220.101.34") == ["tor_exits"]
    assert s.lookup("1.2.3.4") == ["spamhaus_drop"]
    assert s.lookup("1.2.3.5") == []
    assert s.lookup("8.8.8.8") == []


def test_cidr_set_merges_overlaps_with_union_labels():
    s = CIDRSet()
    s.add(parse_cidrs("10.0.0.0/8")[0], "a")
    s.add(parse_cidrs("10.1.0.0/16")[0], "b")
    s.add(parse_cidrs("11.0.0.0/8")[0], "c")
    s.build()
    assert s.lookup("10.1.2.3") == ["a", "b"]
    assert s.lookup("10.200.0.1") == ["a"]
    assert s.lookup("11.0.0.1") == ["c"]
    assert s.lookup("12.0.0.1") == []


def test_cidr_set_ipv6():
    s = CIDRSet()
    s.add(parse_cidrs("2a01::/32")[0], "x")
    s.build()
    assert s.lookup("2a01::1") == ["x"]
    assert s.lookup("2a01:0:ffff::1") == ["x"]
    assert s.lookup("2a01:1::1") == []
    assert s.lookup("2a02::1") == []


IANA_CSV = '''Address Block,Name,RFC,Allocation Date,Termination Date,Source,Destination,Forwardable,Globally Reachable,Reserved-by-Protocol
0.0.0.0/8,"""This network""","[RFC 791, Section 3.2]",1981-09,N/A,True,False,False,False,True
10.0.0.0/8,"Private-Use","[RFC 1918]",1996-02,N/A,True,True,False,False,False
100.64.0.0/10,"Shared Address Space","[RFC 6598]",2012-04,N/A,True,True,False,False,False
1.2.3.0/24,Some-Allocation,[RFC 1],1996-02,N/A,True,True,True,True,False
'''


def test_parse_bogons():
    from ip_intel_mcp.blocklists import parse_bogons
    nets = {str(n) for n in parse_bogons(IANA_CSV)}
    assert nets == {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10"}


def test_bogon_set_matches_rfc1918():
    from ip_intel_mcp.blocklists import CIDRSet, parse_bogons
    s = CIDRSet()
    for n in parse_bogons(IANA_CSV):
        s.add(n, "bogons")
    s.build()
    assert s.lookup("10.1.2.3") == ["bogons"]
    assert s.lookup("100.64.0.1") == ["bogons"]
    assert s.lookup("1.2.3.4") == []
