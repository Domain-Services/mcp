"""Backend clients and parsing logic.

``ssh`` owns the transport, ``ops`` owns the fixed command table (the entire
command surface of this server), and the rest are pure parsers with no I/O:
``nginx_parse``, ``logparse``, ``certs``. ``probe`` composes ops with policy.
"""
