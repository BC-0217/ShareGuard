ShareGuard  |  v0.1.0  |  English

Check files for sensitive information before sharing them

Use a local folder on a 64-bit computer running Windows 10 or 11. The application reads text files and supported ZIP entries on your computer without extracting them to disk.

──────────────────────────────
Download and release notes

https://github.com/BC-0217/ShareGuard/releases/tag/v0.1.0

Compare the SHA-256 hash of the archive with the published checksum before extracting it.

──────────────────────────────
Before you start

Download the Windows archive, extract it and run the program below. The interface starts in Korean. You can switch to English in the menu.

ShareGuard/ShareGuard.exe

──────────────────────────────
First steps

1. Add a file or folder. Select the copy you actually plan to share, then start the scan.
   파일 추가 / 폴더 추가 → 점검 시작

2. The results show identifiers and line numbers rather than secret values. Select one finding and confirm the warning to reveal its location.
   선택 항목 위치 보기

3. Check the list of skipped items even if no matches appear. Remove sensitive data from the copy, rebuild the archive if needed and scan again.
   점검하지 못한 항목

4. To save a report without the original values, choose a new JSON file. Existing files are not overwritten.
   JSON 보고서 저장

Command line example: replace PATH with a local file or directory.
.\cli\shareguard.exe scan "PATH" --json

──────────────────────────────
How to interpret the results

0  —  Complete, no matches. This is not a guarantee of safety.
1  —  Complete, possible sensitive information found.
2  —  Incomplete. Check permissions, file sizes and archive formats.
3  —  Cancelled.
4  —  Error. Check the arguments and the report destination.

──────────────────────────────
Limits

Encrypted entries, nested archives, images and text inside PDF or Office documents are not scanned. This tool does not detect malware or validate credentials.

──────────────────────────────
Examples and technical reference

https://github.com/BC-0217/ShareGuard#readme
