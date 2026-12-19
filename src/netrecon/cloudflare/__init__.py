"""Workstation tool for the Cloudflare configuration netrecon runs behind (#192).

``netrecon-cf dump`` writes the account's Zero Trust organization, Access
applications and policies, identity providers, tunnels and their ingress rules,
and the DNS records for the tunnel hostnames, as normalized YAML under the
gitignored ``local/`` directory. ``netrecon-cf check`` validates that
configuration against what netrecon expects. It doesn't use Django, so the
Health page can reuse it later.
"""
