# False positives and tuning

## brute_force_failed_signins

**What it catches:** many failed sign-ins for one user in a short window.

**Common false positives:**
- User repeatedly mistyping a password
- Broken scripted clients retrying with bad credentials
- MFA / Conditional Access failures that still look like auth failures depending on fields

**Tuning ideas:**
- Raise `BRUTE_FORCE_FAILURE_THRESHOLD` (default 5)
- Narrow `BRUTE_FORCE_WINDOW_MINUTES`
- Ignore known corporate NAT IPs only after investigation

## failed_then_success

**What it catches:** failures followed by a success, especially from a new IP.

**Common false positives:**
- Traveler who failed Wi-Fi captive portal auth then succeeded on cellular
- User unlocked account / fixed password and signed in successfully
- Shared accounts (bad practice) used from multiple IPs

**Tuning ideas:**
- Require MFA claim on the success event before paging
- Weight “new IP + new country” higher than “new IP same city”
- Suppress if password reset audit event exists minutes earlier

## risky_user_threshold

**What it catches:** Entra risky users at medium/high.

**Common false positives:**
- Stale risk state after remediation
- Lab/test accounts intentionally generating risk

**Tuning ideas:**
- Alert only on `riskState == atRisk`
- Exclude known test UPNs
- Require matching recent failed sign-ins before escalating
