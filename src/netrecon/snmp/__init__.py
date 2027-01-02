"""Workstation tool for the SNMPv3 agents netrecon queries.

``netrecon-snmp setup TARGET`` connects to ``TARGET`` over SSH, detects whether
it runs macOS or Linux, and configures its snmpd with a read-only authPriv user.
``netrecon-snmp check HOST`` checks that the user can authenticate to the agent
on ``HOST``.
It doesn't use Django.
"""

PROG = "netrecon-snmp"
