# VulnPulse

A data-analyst project on NVD vulnerabilities (CVEs): what is happening, what is coming next, and what it means for you.

**What we built**
- Power BI dashboard: CVE trends, severity, vendors and weaknesses (CWE)
- Tableau dashboard: the same story, with a 2027 forecast page
- Excel dashboard: overview, exploits and KEV, CWE and vendors, pivot tables
- Machine learning in Python: a monthly forecast of CVE counts, plus a risk profiler model
- Telegram bot (@vulnplusebot): ask the bot, check your risk from chat

**Data sources**
- NVD: all CVEs with their severity (CVSS) and weakness type (CWE)
- EPSS (FIRST): the chance that a CVE will be exploited in the next 30 days
- Exploit-DB: public exploit files, to see which CVEs already have a working exploit
- CISA KEV (Known Exploited Vulnerabilities): CVEs that are confirmed to be attacked in the real world

**Live site:** https://saraahmedaliahmedbassiouni-wq.github.io/VulnPluse/

**About the site**
VulnPulse puts the whole project in one page. You answer 3 to 5 simple questions (your systems, tech stack, how fast you patch) and get a personal risk score, with the vulnerability types you are most likely to face in 2027 and what to do about each one. The score uses the exploit rate (EPSS, Exploit-DB and KEV) together with how many CVEs of each type appear and how severe they are. The site also has the project dashboards, tips for everyday users, a short "how it works" page, and a link to the Telegram bot. No cyber-security knowledge is needed.
