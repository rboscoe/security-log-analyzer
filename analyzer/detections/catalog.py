"""Offline analyst guidance. Links are opened only at the user's request."""
GUIDANCE = {
    "AUTH-001": ("Count failures against one account on a host across IPs.", "Typing errors or stale credentials."),
    "AUTH-002": ("Count failures from one IP against one account on a host.", "A service retrying old credentials."),
    "AUTH-003": ("Look for a success after earlier failures for the same account, IP and host.", "A user recalling a password."),
    "AUTH-004": ("Count distinct accounts with failures from one IP on one host.", "A shared gateway."),
    "ACCT-001": ("Review named creations unless the account or creator is expected.", "Routine onboarding."),
    "PRIV-001": ("Review additions and removals in the listed Windows groups.", "Approved role changes."),
    "PRIV-002": ("Match a new account to a later Windows special-privilege logon or Linux sudo to root on the same host.", "Authorized provisioning."),
    "AUDIT-001": ("Review each Windows audit clear event (1102).", "Planned maintenance."),
}

MAPPINGS = {
    "AUTH-002": ("T1110", "Brute Force", "Credential Access"),
    "AUTH-004": ("T1110.003", "Password Spraying", "Credential Access"),
    "ACCT-001": ("T1136", "Create Account", "Persistence"),
    "PRIV-001": ("T1098.007", "Additional Local or Domain Groups", "Persistence / Privilege Escalation"),
    "AUDIT-001": ("T1685.005", "Clear Windows Event Logs", "Defense Impairment"),
}

def mapping_for(rule, evidence=None):
    # The technique covers adding someone to a group. Removing them is a different action.
    if rule == "PRIV-001" and evidence is not None and "group_member_added" not in evidence:
        return None
    return MAPPINGS.get(rule)


RATIONALE = {
    "AUTH-001": "Failures alone do not identify a credential attack method.",
    "AUTH-002": "Concentrated retries suggest brute force. The authentication method is unknown.",
    "AUTH-003": "A later success does not establish use of compromised credentials.",
    "AUTH-004": "One source targets multiple accounts. Password reuse cannot be verified.",
    "ACCT-001": "Account creation is observed. The account scope may be unknown.",
    "PRIV-001": "Only additions match this technique. Removals are unmapped.",
    "PRIV-002": "The sequence does not establish an escalation mechanism or successful abuse.",
    "AUDIT-001": "The clear event records the action but cannot establish intent.",
}
