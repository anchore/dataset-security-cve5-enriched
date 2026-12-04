# NVD reconcile decisions

One section per CVE. Delete this file before merging.

## CVE-2026-101516

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-101633

- `oracle:mysql_router`: **skipped, kept ours**
  - NVD ranges: `=26.7`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-101677

- `oracle:mysql_connector/j`: **skipped, kept ours**
  - NVD ranges: `=26.7`
  - Flagged because: downstream / appliance vendor

## CVE-2026-101678

- `oracle:mysql_connector/j`: **added NVD's CPE**
  - Entry: #0 Oracle Corporation/MySQL Connectors
  - NVD ranges: `=26.7`
  - Flagged because: downstream / appliance vendor

## CVE-2026-101766

- `oracle:mysql_cluster`: **skipped, kept ours**
  - NVD ranges: `=26.7`, `=26.7.1`, `>=8.0, <=8.0.49`, `>=8.4, <=8.4.12`, `>=9.7, <=9.7.3`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:mysql_server`: **took NVD's ranges**
  - Entry: #0 Oracle Corporation/MySQL Server
  - NVD ranges: `=26.7`, `=26.7.1`, `>=8.4, <=8.4.12`, `>=9.7, <=9.7.3`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:mysql_cluster`: **skipped, kept ours**
  - NVD ranges: `=26.7`, `=26.7.1`, `>=8.0, <=8.0.49`, `>=8.4, <=8.4.12`, `>=9.7, <=9.7.3`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:mysql_cluster`: **took NVD's ranges**
  - Entry: #1 Oracle Corporation/MySQL Cluster
  - NVD ranges: `=26.7`, `=26.7.1`, `>=8.0, <=8.0.49`, `>=8.4, <=8.4.12`, `>=9.7, <=9.7.3`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-101768

- `oracle:mysql_connector/j`: **skipped, kept ours**
  - NVD ranges: `=26.7`
  - Flagged because: downstream / appliance vendor
- `oracle:mysql_connector/j`: **added NVD's CPE**
  - Entry: #0 Oracle Corporation/MySQL Connectors
  - NVD ranges: `=26.7`
  - Flagged because: downstream / appliance vendor

## CVE-2026-101804

- `oracle:mysql_connector/odbc`: **added NVD's CPE**
  - Entry: #0 Oracle Corporation/MySQL Connectors
  - NVD ranges: `=26.7.1`
  - Flagged because: downstream / appliance vendor

## CVE-2026-45265

- `bacnetstack:bacnet_stack`: **skipped, kept ours**
  - NVD ranges: `<1.4.4`, `=1.5`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-45341

- `bacnetstack:bacnet_stack`: **skipped, kept ours**
  - NVD ranges: `=1.5`, `>=1.4, <1.4.4`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-46674

- `bacnetstack:bacnet_stack`: **skipped, kept ours**
  - NVD ranges: `<1.4.4`, `=1.5`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-46676

- `bacnetstack:bacnet_stack`: **skipped, kept ours**
  - NVD ranges: `=1.5`, `>=1.4, <1.4.4`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-46677

- `bacnetstack:bacnet_stack`: **skipped, kept ours**
  - NVD ranges: `<1.4.4`, `=1.5`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-49990

- `bacnetstack:bacnet_stack`: **skipped, kept ours**
  - NVD ranges: `=1.5`, `>=1.4.2, <1.4.5`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-52788

- `bacnetstack:bacnet_stack`: **skipped, kept ours**
  - NVD ranges: `<1.4.5`, `=1.5`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-60589

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20`, `=21.0.12`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32`, `=17.0.20`, `=21.0.12`, `=25.0.4`, `=26.0.2`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32`, `=17.0.20`, `=21.0.12`, `=25.0.4`, `=26.0.2`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-61308

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20`, `=21.0.12`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32`, `=17.0.20`, `=21.0.12`, `=25.0.4`, `=26.0.2`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32`, `=17.0.20`, `=21.0.12`, `=25.0.4`, `=26.0.2`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64576

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=5.13, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64577

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=5.18, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64578

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=5.15, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64587

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.0`, `>=3.11, <5.10.253`, `>=5.11, <5.15.203`, `>=5.16, <6.1.167`, `>=6.13, <6.18.19`, `>=6.19, <6.19.9`, `>=6.2, <6.6.130`, `>=6.7, <6.12.78`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64588

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.14, <6.18.39`, `>=6.19, <7.1.4`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64589

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.13`, `>=6.12.11, <6.12.96`, `>=6.13.1, <6.18.39`, `>=6.19, <7.1.4`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64590

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=5.11, <5.15.217`, `>=5.16, <6.1.184`, `>=5.6, <5.10.266`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.2, <6.6.148`, `>=6.7, <6.12.96`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64591

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.0`, `>=6.18.20, <6.18.39`, `>=6.19.10, <7.0`, `>=7.0.1, <7.1.4`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64592

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.12, <6.12.96`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64593

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=4.3, <5.10.261`, `>=5.11, <5.15.212`, `>=5.16, <6.1.178`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.2, <6.6.145`, `>=6.7, <6.12.96`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64594

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.0, <5.10.261`, `>=5.11, <5.15.212`, `>=5.16, <6.1.178`, `>=6.13, <6.18.40`, `>=6.19, <7.1.4`, `>=6.2, <6.6.145`, `>=6.7, <6.12.97`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64595

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=7.1, <7.1.4`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64596

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.16`, `>=6.15.6, <6.16`, `>=6.16.1, <6.18.39`, `>=6.19, <7.1.4`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64597

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.8`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.6.32, <6.6.145`, `>=6.8.1, <6.12.96`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64598

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.3, <6.6.145`, `>=6.7, <6.12.96`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64599

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=5.11, <5.15.212`, `>=5.16, <6.1.178`, `>=5.5, <5.10.261`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.2, <6.6.145`, `>=6.7, <6.12.96`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64601

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.18, <6.18.39`, `>=6.19, <7.1.4`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64602

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=3.16, <5.10.261`, `>=5.11, <5.15.212`, `>=5.16, <6.1.178`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.2, <6.6.145`, `>=6.7, <6.12.96`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-64603

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.8, <6.12.96`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64604

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.18, <5.10.261`, `>=5.11, <5.15.212`, `>=5.16, <6.1.178`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.2, <6.6.145`, `>=6.7, <6.12.96`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-64675

- `bacnetstack:bacnet_stack`: **skipped, kept ours**
  - NVD ranges: `<1.4.5`, `=1.5`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68081

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=5.11, <5.15.226`, `>=5.16, <6.1.191`, `>=5.2, <5.10.275`, `>=6.13, <6.18.40`, `>=6.19, <7.1.5`, `>=6.2, <6.6.160`, `>=6.7, <6.12.114`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68082

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.9, <5.10.266`, `>=5.11, <5.15.217`, `>=5.16, <6.1.184`, `>=6.13, <6.18.46`, `>=6.19, <7.1.6`, `>=6.2, <6.6.153`, `>=6.7, <6.12.105`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68085

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.1`, `=7.2`, `>=5.10.258, <5.11`, `>=5.15.209, <5.16`, `>=6.1.175, <6.2`, `>=6.12.92, <6.12.96`, `>=6.18.34, <6.18.39`, `>=6.6.142, <6.7`, `>=7.0.11, <7.1`, `>=7.1.1, <7.1.4`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68090

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.3, <5.10.261`, `>=5.11, <5.15.212`, `>=5.16, <6.1.178`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.2, <6.6.145`, `>=6.7, <6.12.96`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68091

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.8`, `>=4.19.307, <4.20`, `>=5.10.210, <5.10.261`, `>=5.15.149, <5.15.212`, `>=5.4.269, <5.5`, `>=6.1.79, <6.1.178`, `>=6.13, <6.18.39`, `>=6.19, <7.1.4`, `>=6.6.18, <6.6.145`, `>=6.7.6, <6.8`, `>=6.8.1, <6.12.96`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68092

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.13`, `>=6.12.5, <6.12.97`, `>=6.13.1, <6.18.39`, `>=6.19, <7.1.4`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68093

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=2.6.21, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68094

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.1`, `=7.2`, `>=7.1.1, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68095

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.14, <6.18.42`, `>=6.19, <7.1.6`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68105

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.11, <6.12.114`, `>=6.13, <6.18.57`, `>=6.19, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68106

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.2, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68107

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.17`, `=7.2`, `>=6.1.191, <6.2`, `>=6.12.48, <6.12.101`, `>=6.16.8, <6.17`, `>=6.17.1, <6.18.42`, `>=6.19, <7.1.6`, `>=6.6.107, <6.6.148`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68108

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.2, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68109

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=7.0, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68110

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.4, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68111

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.12, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68112

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.12, <6.6.148`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68113

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.11, <6.12.101`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68114

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=7.0, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68115

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=5.3, <5.10.265`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68116

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.4, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68117

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=5.19`, `=7.2`, `>=4.14.289, <4.15`, `>=4.19.253, <4.20`, `>=4.9.324, <4.10`, `>=5.10.132, <5.10.265`, `>=5.15.56, <5.15.216`, `>=5.18.13, <5.19`, `>=5.19.1, <6.1.183`, `>=5.4.207, <5.5`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68118

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=3.0.58, <3.1`, `>=3.2.37, <3.3`, `>=3.4.25, <3.5`, `>=3.6, <6.1.191`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.153`, `>=6.7, <6.12.105`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68132

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.17, <5.10.266`, `>=5.11, <5.15.217`, `>=5.16, <6.1.184`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.153`, `>=6.7, <6.12.105`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68133

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.9, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68134

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68135

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.5, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68136

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=5.11, <5.15.226`, `>=5.16, <6.1.184`, `>=5.6, <5.10.266`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.153`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68148

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.1, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68149

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.2`, `=7.2`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2.1, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68150

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.16, <6.18.42`, `>=6.19, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68151

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=2.6.12`, `=7.2`, `>=2.6.12.1, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68173

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.15`, `=7.2`, `>=6.14.6, <6.15`, `>=6.15.1, <6.18.42`, `>=6.19, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68174

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.14, <6.18.42`, `>=6.19, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68198

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=3.2, <5.10.266`, `>=5.11, <5.15.217`, `>=5.16, <6.1.184`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.151`, `>=6.7, <6.12.103`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68199

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=3.2, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68212

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.16, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68213

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.15, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68214

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=4.7, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68215

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.10, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68216

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.5, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68217

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.1, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68218

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=2.6.31, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68219

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.4, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68220

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.4, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68221

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68222

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.12, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68223

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=5.3, <5.10.265`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68224

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.19, <7.1.6`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68225

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.8, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68226

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=2.6.24, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68227

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.17, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68228

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.8, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68229

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=5.10, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68230

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=6.16, <6.18.42`, `>=6.19, <7.1.6`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68231

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `>=3.17, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: NVD drops our prerelease starts

## CVE-2026-68232

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.15, <6.18.42`, `>=6.19, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68233

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.5, <6.1.191`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.160`, `>=6.7, <6.12.114`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68234

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.14, <5.10.265`, `>=5.11, <5.15.216`, `>=5.16, <6.1.183`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68235

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=6.19, <7.1.6`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68236

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=7.2`, `>=4.15, <5.10.271`, `>=5.11, <5.15.222`, `>=5.16, <6.1.189`, `>=6.13, <6.18.42`, `>=6.19, <7.1.6`, `>=6.2, <6.6.148`, `>=6.7, <6.12.101`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-68480

- `linux:linux_kernel`: **skipped, kept ours**
  - NVD ranges: `=6.5`, `=7.2`, `>=5.10.189, <5.10.264`, `>=5.15.125, <5.15.215`, `>=6.1.44, <6.1.182`, `>=6.13, <6.18.43`, `>=6.19, <7.1.7`, `>=6.4.9, <6.5`, `>=6.5.1, <6.6.150`, `>=6.7, <6.12.102`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-70907

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20`, `=21.0.12`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32`, `=17.0.20`, `=21.0.12`, `=25.0.4`, `=26.0.2`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32`, `=17.0.20`, `=21.0.12`, `=25.0.4`, `=26.0.2`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83374

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)
- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83376

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83380

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-87286

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=25.0.4.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-87287

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=25.0.4.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-87288

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=25.0.4.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91397

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91398

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91400

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91415

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91418

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91462

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91464

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83376

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83380

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91394

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91397

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91398

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91400

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91415

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91418

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91462

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91464

- `oracle:graalvm_for_jdk`: **skipped, kept ours**
  - NVD ranges: `=17.0.20.1`, `=21.0.12.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83376

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83380

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91394

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91397

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91398

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91400

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91415

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91418

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91462

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91464

- `oracle:jdk`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83376

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-83380

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91394

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91397

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91398

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91400

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91415

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91418

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91462

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91464

- `oracle:jre`: **skipped, kept ours**
  - NVD ranges: `=1.8`, `=11.0.32.1`, `=17.0.20.1`, `=21.0.12.1`, `=25.0.4.1`, `=27`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91464

- `oracle:graalvm`: **skipped, kept ours**
  - NVD ranges: `=21.3.19.1.1`
  - Flagged because: end written differently (<=last vs <fix, or a pinned release)

## CVE-2026-91418

- `oracle:javafx`: **added NVD's CPE**
  - Entry: #4 Oracle Corporation/OpenJFX
  - NVD ranges: `=21.0.12`, `=25.0.4`, `=27`
  - Flagged because: downstream / appliance vendor
