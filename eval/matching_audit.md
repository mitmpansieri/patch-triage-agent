# Matching audit (2026-12-05)

Question: are the large Windows Server (8 Sep) and iOS/iPadOS (15 Sep) match counts real, or is another vendor's product 'running on' the asset being counted? Evidence below; verdicts at the end.

## 8 Sep 2026 (Patch Tuesday), Microsoft Windows Server: 684 CVEs matched to A04

- Assigner (CNA): {'secure@microsoft.com': 684}
- CVE id year: {'2026': 684}
- Published (UTC hour): {'2026-09-08 18:00': 684}
- Whole window: 1559 CVEs; id years {'2026': 1548, '2025': 11}
- Affected (vendor, product) pairs per matched CVE: median 16

Random sample of 20 (seed 20261205):

| CVE | matched pair | description (day 0, start) |
|---|---|---|
| CVE-2026-68825 | Microsoft / Windows Server 2025 | Use after free in Windows Bind Filter Driver allows an authorized attacker to elevate privileges locally. |
| CVE-2026-69819 | Microsoft / Windows Server 2012 | Out-of-bounds write in RPC Runtime allows an unauthorized attacker to execute code over a network. |
| CVE-2026-80093 | Microsoft / Windows Server 2019 | Use after free in Windows Cloud Files Mini Filter Driver allows an authorized attacker to elevate privileges locally. |
| CVE-2026-68837 | Microsoft / Windows Server 2016 | Use after free in Windows File History Service allows an authorized attacker to elevate privileges locally. |
| CVE-2026-68832 | Microsoft / Windows Server 2012 | Integer overflow or wraparound in Windows NTFS allows an authorized attacker to elevate privileges locally. |
| CVE-2026-83968 | Microsoft / Windows Server 2016 | Use after free in Windows Biometric Service allows an authorized attacker to elevate privileges locally. |
| CVE-2026-69790 | Microsoft / Windows Server 2019 | Heap-based buffer overflow in Windows Credential Providers allows an authorized attacker to elevate privileges locally. |
| CVE-2026-69910 | Microsoft / Windows Server 2016 | Stack-based buffer overflow in Windows Hyper-V allows an unauthorized attacker to execute code over a network. |
| CVE-2026-73014 | Microsoft / Windows Server 2016 | Missing authorization in Data Sharing Service Client allows an authorized attacker to elevate privileges locally. |
| CVE-2026-69427 | Microsoft / Windows Server 2012 | Out-of-bounds read in Windows VOLSNAP.SYS allows an authorized attacker to elevate privileges over a network. |
| CVE-2026-69322 | Microsoft / Windows Server 2022 | Double free in Microsoft Windows Search Component allows an authorized attacker to elevate privileges over a network. |
| CVE-2026-72957 | Microsoft / Windows Server 2012 | Heap-based buffer overflow in Windows Deployment Services allows an authorized attacker to execute code locally. |
| CVE-2026-73002 | Microsoft / Windows Server 2016 | Integer overflow or wraparound in Windows Biometric Service allows an authorized attacker to elevate privileges locally. |
| CVE-2026-83989 | Microsoft / Windows Server 2012 | Out-of-bounds read in Windows Services for NFS ONCRPC XDR Driver allows an unauthorized attacker to deny service over a network. |
| CVE-2026-69287 | Microsoft / Windows Server 2012 | Use after free in Windows Remote Desktop Services allows an authorized attacker to elevate privileges locally. |
| CVE-2026-81354 | Microsoft / Windows Server 2019 | Heap-based buffer overflow in Windows Hello allows an authorized attacker to elevate privileges locally. |
| CVE-2026-69534 | Microsoft / Windows Server 2016 | Improper neutralization of special elements used in a command ('command injection') in Windows Program Compatibility Assistant Service allows an authorized attacker to el |
| CVE-2026-69368 | Microsoft / Windows Server 2012 R2 | Heap-based buffer overflow in Windows Overlay Filter allows an authorized attacker to elevate privileges locally. |
| CVE-2026-72999 | Microsoft / Windows Server 2016 | Out-of-bounds read in Windows USB Hub Driver allows an unauthorized attacker to elevate privileges with a physical attack. |
| CVE-2026-68840 | Microsoft / Windows Server 2012 R2 | Concurrent execution using shared resource with improper synchronization ('race condition') in Windows USB Driver allows an authorized attacker to elevate privileges loca |

## 15 Sep 2026 brief window, Apple iOS and iPadOS: 139 CVEs matched to A26

- Assigner (CNA): {'product-security@apple.com': 139}
- CVE id year: {'2026': 139}
- Published (UTC hour): {'2026-09-14 21:00': 139}
- Whole window: 726 CVEs; id years {'2026': 722, '2024': 1, '2025': 3}
- Affected (vendor, product) pairs per matched CVE: median 4

Random sample of 20 (seed 20261205):

| CVE | matched pair | description (day 0, start) |
|---|---|---|
| CVE-2026-28960 | Apple / iOS and iPadOS | A denial-of-service issue was addressed with improved validation. This issue is fixed in iOS 18.7.10 and iPadOS 18.7.10. A remote attacker may be able to cause a denial-o |
| CVE-2026-84621 | Apple / iOS and iPadOS | An authorization issue was addressed with improved access control. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Sequ |
| CVE-2026-28968 | Apple / iOS and iPadOS | An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, mac |
| CVE-2026-28966 | Apple / iOS and iPadOS | An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, mac |
| CVE-2026-84615 | Apple / iOS and iPadOS | An authorization issue was addressed with improved state management. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, tvOS 27, visionOS 27. An app m |
| CVE-2026-84632 | Apple / iOS and iPadOS | The issue was addressed with improved memory handling. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Sequoia 15.8, ma |
| CVE-2026-65405 | Apple / iOS and iPadOS | A memory initialization issue was addressed with improved memory handling. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, ma |
| CVE-2026-65345 | Apple / iOS and iPadOS | A permissions issue was addressed with additional restrictions. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Sequoia |
| CVE-2026-86898 | Apple / iOS and iPadOS | A logic issue was addressed with improved state management. This issue is fixed in Safari 27, iOS 27 and iPadOS 27, macOS Golden Gate 27, visionOS 27. Opening a malicious |
| CVE-2026-64714 | Apple / iOS and iPadOS | A memory corruption issue was addressed with improved bounds checking. This issue is fixed in iOS 18.7.10 and iPadOS 18.7.10, macOS Golden Gate 27, macOS Sequoia 15.7.8,  |
| CVE-2026-84518 | Apple / iOS and iPadOS | This issue was addressed through improved state management. This issue is fixed in Safari 27, iOS 27 and iPadOS 27, macOS Golden Gate 27. A malicious website may be able  |
| CVE-2026-65360 | Apple / iOS and iPadOS | A race condition was addressed with improved state handling. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Sequoia 15 |
| CVE-2026-43664 | Apple / iOS and iPadOS | This issue was addressed with improved data protection. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Sequoia 15.8, m |
| CVE-2026-84617 | Apple / iOS and iPadOS | An authorization issue was addressed with improved state management. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Se |
| CVE-2026-84629 | Apple / iOS and iPadOS | This issue was addressed with additional entitlement checks. This issue is fixed in iOS 27 and iPadOS 27, tvOS 27, visionOS 27, watchOS 27. An app may be able to fingerpr |
| CVE-2026-84623 | Apple / iOS and iPadOS | An authorization issue was addressed with improved state management. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27. An app may be able to fingerpr |
| CVE-2026-84571 | Apple / iOS and iPadOS | A buffer overflow was addressed with improved bounds checking. This issue is fixed in iOS 27 and iPadOS 27, macOS Golden Gate 27, tvOS 27, visionOS 27, watchOS 27. Proces |
| CVE-2026-84489 | Apple / iOS and iPadOS | A buffer overflow was addressed with improved bounds checking. This issue is fixed in iOS 18.7.10 and iPadOS 18.7.10, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Se |
| CVE-2026-84583 | Apple / iOS and iPadOS | A permissions issue was addressed with additional restrictions. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Sequoia |
| CVE-2026-64756 | Apple / iOS and iPadOS | A path handling issue was addressed with improved validation. This issue is fixed in iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Sequoia 15.8, macOS Tahoe 26.7. An  |

## Verdicts (read by hand, 2026-12-05)

**Windows Server, 8 Sep: 20 of 20 correct (0% wrong).** Every one of the 684 was assigned by Microsoft's own CNA
(secure@microsoft.com), all have 2026 ids and were published together at 18:00 UTC (the Patch Tuesday release),
and every sampled description names a Windows component (Bind Filter Driver, RPC Runtime, NTFS, Hyper-V, Remote
Desktop Services, ...) with "Windows Server 20xx" in Microsoft's own affected list (median 16 affected products
per CVE: Windows 10/11 and every supported Windows Server). No backlog: of 1,559 CVEs that day, 1,548 have 2026 ids
and 11 have 2025 ids (none of them Windows Server). So the count is real for this data: NVD lists 966 Microsoft
CVEs on 8 Sep 2026, far more than a typical ~100-150 Patch Tuesday; we match what NVD publishes and do not
re-check Microsoft's volume.

**iOS/iPadOS, 15 Sep: 20 of 20 correct (0% wrong).** All 139 were assigned by Apple (product-security@apple.com),
2026 ids, one release at 21:00 UTC on 14 Sep; every sampled description says "This issue is fixed in iOS ... and
iPadOS ...". Many are also fixed in macOS/tvOS/watchOS (they also match A27 macOS, shown as also_matches).

**No third-party product was counted as Windows Server in the data.** A synthetic check found the matcher WOULD
have done it for a product named "... on Windows Server" (matched) or "... Agent for Windows Server" (candidate via
retrieval), so a platform rule was added (analyst/matching.py `runs_on`, tests in test_profile_and_matching.py).
Re-running the breakdown after the rule: unchanged (8 Sep 847 matched, 1 candidate; 15 Sep 255 matched).
Below the 10% threshold for both samples: no stop.
