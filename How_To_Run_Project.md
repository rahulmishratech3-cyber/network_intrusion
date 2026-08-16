# 👨‍💻 Team Operation & Demo Guide (NIDS/IPS)

Ye file specifically team members ke liye design ki gayi hai taaki bina kisi pichli coding knowledge ke bhi aap is pure Machine Learning + Cybersecurity project ko asaani se apne PC par run kar sakein aur examiners/internals ke samne project test karke dikha sakein!

---

## Part 1: First-Time Setup & Execution

### Option A: Windows Users (Recommended Setup)
1. Is pure project folder ko download karke Desktop par extract/unzip karein.
2. Folder open karein aur **`start_nids.bat`** file dhoondein.
3. Us par **Right-click** karein aur strictly **"Run as Administrator"** select karein. (NIDS ko PC ki Wi-Fi chip sniff karne ke liye hamesha Administrator permission lagti hai).
4. Ek Command window open hogi. Agar aapke PC me **Python 3** ya **Node.js** nahi honge, to window aapse permission maang kar automatically unhe Microsoft/Official servers se download & install kardegi (Press 'Y' if asked).
5. Sab install hone pe wo 2 new black screen windows open karegi:
   - **Backend Window:** Jo Traffic sniff karegi. *(Note: Pehli baar machine learning algorithm "KDD Cup" ka ek bada dataset internet se fetch karke train hogi jisme approx 30 seconds lagte hain. "✅ ML Model Training Complete!" aane tak rukiye)*.
   - **Frontend Window:** Jo React Website on karegi.

### Option B: Linux ya MacOS Users
1. Terminal me project folder ke andar jaiye.
2. Pehle execution ki permission dijiye: `chmod +x start_nids.sh`
3. Aur phir seedhe is file ko Administrator password (sudo) ke sath chalaiye: `sudo ./start_nids.sh`

---

## Part 2: Operating the Dashboard (UI)
1. Jab aapki dono command windows successfully chal rahi hon, ek Web Browser kholiye.
2. Search bar me jaiye: **`http://localhost:5173`**
3. Aapko ek Glassmorphic, Neon Cybersecurity UI milega.
4. **Logs & Traffic** tab par jaiye aur "Enable Real-Time Telemetry" on kariye. System background ke saare Live physical network packets ko padh-padh ke aapki screen par matrix jaisi speed me fenkna shuru kar dega!

---

## Part 3: How to Demo/Test an Attack (Important for Presentations!)
Jab aapke professors test karne ko bolein, to aap apne hi laptop se ek farzi (simulated) attack generate krke is NIDS se pakadwa sakte hain. Apne dashboard ko samne open rakhiye aur dusre koi aur nayi CMD window me ye commands chalaiye:

### Demo 1: The Signature Detection (SQL Injection Hacker Simulation)
Is command se hum ek malicious string server ki taraf fenkenge jo normally websites hack karne me use hoti hai.
1. Dhyan se naye CMD window me yeh type kariye:
   `curl "http://127.0.0.1:5000/?test=admin' OR 1=1--"`
2. **React Dashboard** me `Recent Intrusions` column par nazar rakhein. Dekhiye kaise aapka Regex signature engine milliseconds ke andar is string ko intercept kardega aur ek red **"SQL Injection Attempt Detected!"** alert emit kardega!!

### Demo 2: The Anomaly Machine Learning Detection (DDoS Ping Flood Simulation)
Iska maqsad apke Zero-Day (unknown traffic pattern) Machine Learning AI (Isolation Forest) model ko trigger karna hai jo usne *KDD Dataset* padhkar seekha hai. 
1. Apne terminal se ek bohot oversized payload ka flood (DDoS style) PC pe waapis maariye:
   `ping -s 6000 127.0.0.1`
2. Backend ka Isolation Forest AI turant ye calculate karega ki "In pings ki Size bohot abnormally badi hai aur Time Delay (IAT) lagbhag zero hai". AI in packets ko block kardega aur Dashboard par **"Neural Anomaly Detected"** warning dega!

### Demo 3: The Active Prevention System (IPS Firewall Block Feature)
Teesra demo sabse powerful hai jisme aapka NIDS Firewall ban jata hai:
1. React UI me `Recent Intrusions` list ke samne red rang ka **[BLOCK]** button hai.
2. Us attacker ke saamne block button dabaiye aur confirm kijiye.
3. System Logs me dekhiye! Aapka React turant aapke Python ko signal bhejega jo aapki Windows ka `netsh` ya Linux ka `iptables` OS kernel firewall access karke hardware level par us Hacker ka IP hamesha ke liye block (Drop connection) mar dega!! 

In 3 tests ke through aapki poori architecture, AI Machine Learning, aur Hardware Interfacing complete 100% demo ho jayegi bina kisi internet requirement ke. 

---

## Part 4: Shutting Down Safely
Jab apka presentation (ya research study) puri ho jaye, toh un dono Terminal CMD windows ko directly (X) par click karke cut kar dijiye. Isse saare Node servers aur Sniffing daemons perfectly memory se delete ho jayenge.
