IIT (BHU) Varanasi — Student LMS Mac App
==========================================

ONLY distribute files from Student-App/dist/ (never the server kit or private keys).

How to install on each student Mac:
1. Make sure the student Mac's IPv4 address is added to ~/IITBHU-LMS/Lab-addresses.txt
   on the server Mac using ./08-Lab-Access.command (then type APPLY).
2. Copy IIT-BHU-LMS-Student.dmg (or IIT-BHU-LMS-Installer.pkg) to the student Mac.
3. Recommended: Run IIT-BHU-LMS-Installer.pkg as administrator.
   - Installs /Applications/IIT-BHU-LMS.app
   - Verifies Lab-CA.crt SHA-256 fingerprint and trusts it for SSL in System Keychain.
   (Alternatively, drag IIT-BHU-LMS.app to /Applications — the app itself also pins
    and verifies the exact Lab-CA.crt fingerprint internally.)
4. Open "IIT (BHU) LMS" from Applications and sign in with your Moodle student account.
   The app starts a clean non-persistent session on every launch so previous student
   sessions/cookies are never shared between classes.
