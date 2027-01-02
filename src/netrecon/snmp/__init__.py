"""Workstation tool that sets a machine up to answer netrecon's SNMPv3 queries.

``netrecon-snmp TARGET`` connects to ``TARGET`` over SSH, detects whether it
runs macOS or Linux, and configures its snmpd with a read-only authPriv user.
It doesn't use Django.
"""
