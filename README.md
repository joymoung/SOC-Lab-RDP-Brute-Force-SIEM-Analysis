1. Executive Summary
A high-level paragraph summarizing the simulated security incident. It will state that a successful Brute Force RDP (Remote Desktop Protocol) attack occurred against a critical Windows Server, leading to a compromised account, and that the SOC team (you) successfully detected and contained it.

2. Incident Timeline
A chronological breakdown of the attack, usually formatted in a clean bulleted list. For example:

02:15 AM: Initial spike in failed RDP login attempts detected (Event ID 4625).

02:22 AM: Successful login achieved by the attacker (Event ID 4624).

02:35 AM: SIEM alert triggered and SOC analyst investigation begins.

02:50 AM: Compromised host isolated from the network.

3. Asset & Threat Intelligence Data
A technical table or section detailing exactly what was compromised.

Compromised Asset: Windows Server 2022 (e.g., Gari-DB-01).

Compromised Account: A specific user account (e.g., Admin_Service_Acct).

Attacker Origin: The malicious IP address from which the attack originated.

4. Immediate Remediation Actions
A list of the steps taken to stop the bleeding and secure the business.

Isolating the infected server from the main corporate network.

Forcing a global password reset for the compromised account.

Blocking the attacker's IP address at the perimeter firewall.

5. Long-Term Strategic Recommendations
How to prevent this from happening again (this proves your management mindset).

Implementing Multi-Factor Authentication (MFA) for all Remote Desktop sessions.

Restricting RDP access so it is only accessible via a secure corporate VPN.
## Run Locally

**Prerequisites:**  Node.js


1. Install dependencies:
   `npm install`
2. Set the `GEMINI_API_KEY` in [.env.local](.env.local) to your Gemini API key
3. Run the app:
   `npm run dev`
