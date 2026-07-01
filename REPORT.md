# Shepherd's Gate Health Cooperative Authentication Risk Report

## Executive Summary

Shepherd's Gate should treat identity misuse as an active operational risk, not a distant technical concern. The authentication review found signs of account takeover, off-hours administrator use, password spraying, brute-force login attempts, and a privilege escalation event.

I recommend running the tuned detector daily, sending administrator and privilege-change alerts to immediate review, and adding out-of-band approval for any payment, vendor, payroll, or access change requested through voice or video.

## Tuning Decision

The final configuration used these settings: impossible-travel threshold of 5,000 km/h, business hours of 8:00 a.m. through 5:59 p.m., six failed logins against one account within 30 minutes for brute force, and failed logins against five different accounts from one source IP within 30 minutes for password spraying.

The impossible-travel setting was raised from the starter value because the lower value flagged a domestic executive travel pattern that the labeled set did not treat as malicious. The higher threshold still catches the extreme Chicago-to-Lagos login in 11 minutes.

The named tradeoff is alert fatigue versus missed compromise. A lower travel threshold catches more unusual movement, but it also creates noise from domestic travel, VPN changes, or executive travel patterns. A higher threshold accepts that some unusual-but-possible movement may not alert, while preserving attention for events that are physically impossible or paired with other risky behavior.

## Findings

The tuned detector found all 10 known malicious events in the labeled set and did not flag any clean event. The alert list included one impossible-travel login, two off-hours administrator events, one brute-force cluster, five password-spray targets, and one privilege escalation event.

The highest-risk sequence is the `mcompton` activity. The account logged in from Chicago, then appeared in Lagos 11 minutes later, and the next morning received administrator privileges.

## Recommended Controls

Require phishing-resistant multifactor authentication for administrators, billing staff, executives, and AI agent owners.

Require out-of-band confirmation for payment, vendor, payroll, bank-account, and privileged-access changes. A video call or voice call should never be the only approval channel.

Create a daily identity review queue that prioritizes off-hours administrator actions, role assignments, impossible travel, and spray activity from a single IP.

## CISO Memo

The operational decision for Shepherd's Gate is to tune the detector toward high-confidence identity compromise instead of maximum sensitivity. The main tradeoff is that a very sensitive detector creates more false positives, which costs analyst time and makes staff less likely to trust alerts. The chosen configuration keeps the queue small while still catching the events most likely to create patient-record exposure, fraudulent payments, or unauthorized administrator access.

## Deepfake Playbook

For synthetic voice or video requests, Shepherd's Gate should use out-of-band controls before acting. Payment changes, vendor changes, payroll changes, bank-account updates, administrator access, and emergency exceptions must be confirmed through a separate trusted channel such as an internal ticket, a known phone number from the directory, or a pre-approved executive approval workflow. Staff should not rely on caller ID, meeting links, voice likeness, or video appearance as proof of identity.

## AI Usage Disclosure

Codex was used as directed by the instructor to generate the detector code, tuned configuration, labeled output, and report draft for this assignment.
