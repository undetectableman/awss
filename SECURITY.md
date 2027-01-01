# Security Policy

## Supported Versions

AWSS is being prepared for its first independent public release. No AWSS release
has been published yet, so there is no supported-version matrix at this time.
Once releases are published, this section will identify the maintained versions.

## Reporting a Vulnerability

Please do not disclose a suspected vulnerability in AWSS through a public issue,
discussion, or pull request. Until the project has a dedicated private reporting
endpoint, contact the project maintainer through a private contact channel they
have explicitly provided. Do not send AWSS vulnerability reports to an unrelated
project or repository.

Include the AWSS version or commit, the relevant command or configuration, the
observed behaviour, the expected behaviour, and the security impact. A proof of
concept using a local fixture or a system you own is preferred. Remove real
credentials, session cookies, private scan reports, and sensitive target details.

## Coordinated Disclosure

AWSS intends to follow coordinated disclosure. Remediation and disclosure
timelines should be agreed privately with the project maintainer. No public
advisory endpoint or publication deadline is promised until one is configured.

## Authorized Use

AWSS is a security assessment tool. Use it only against systems you own or for
which you have explicit permission to test. Running AWSS does not grant
authorization to assess a target. The project authors accept no liability for
unauthorized or unlawful use.

## Scope

Report privately if a vulnerability could:

- cause a request to reach a host outside the authorized scan scope;
- bypass Active Mode authorization or cause a passive scan to send crafted
  requests;
- expose credentials, cookies, session values, or other secrets in reports,
  logs, or scan metadata;
- bypass authentication or authorization in the Web API or dashboard;
- cause unsafe handling of untrusted target content, imported API descriptions,
  saved reports, or configuration files; or
- expose an exploitable vulnerability in a dependency used by AWSS.

A finding reported by AWSS about a scanned target is not, by itself, a
vulnerability in AWSS. False positives and missed detections should be reported
as ordinary bugs, without testing systems you are not authorized to assess.

## Scan Safety

- Passive Mode is the default and is intended for read-oriented assessment.
- Active Mode requires an explicit `--authorized-by` attestation in the CLI or
  `authorized_by` in the Web API.
- Scan profiles restrict the checks that may run; they cannot override engine
  safety policy.
- Stored-XSS requires its explicit opt-in under the authorized profile.
- Command-injection checks are hard-disabled and cannot be enabled by a profile
  or opt-in.
- State-changing checks, including upload, CSRF confirmation, POST-form
  submission, and stored-XSS, are separately gated and should be used only in
  controlled environments with a cleanup plan.
- Scope enforcement, request budgets, concurrency limits, delays, and timeouts
  constrain scan behaviour.

The optional Web API (`awss-web`) and dashboard apply the same Active Mode
authorization requirement as the CLI.
