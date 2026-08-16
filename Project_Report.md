# TITLE PAGE

A
PROJECT REPORT

On

**Network Intrusion Detection System using Artificial Intelligence and Real-time Active Defense**
Submitted In Partial Fulfillment of the Requirements For the Degree of
Bachelor of Technology
In
**Computer Science and Engineering**

Submitted By:
**[Student Name 1]** ([Student Roll No 1])
**[Student Name 2]** ([Student Roll No 2])
**[Student Name 3]** ([Student Roll No 3])

Under the Supervision of
**[Supervisor Name with designation]**

I.T.S Engineering College, Greater Noida
Affiliated to
**DR. A.P.J. ABDUL KALAM TECHNICAL UNIVERSITY**
LUCKNOW, UTTAR PRADESH (SESSION: May 2025)

---

# DECLARATION

We **[Student Names]** hereby declare that this submission is our own work and that, to the best of our knowledge and belief, it contains no material previously published or written by another person nor material which to a substantial extent has been accepted for the award of any other degree of the university or other institute of higher learning, except where due acknowledgment has been made in the text.

Signature: ________________
Name: [Student 1] 
Roll No.: [Roll No 1] 
Date : ____________

Signature: ________________
Name: [Student 2] 
Roll No.: [Roll No 2] 
Date : ____________

Signature: ________________
Name: [Student 3] 
Roll No.: [Roll No 3] 
Date : ____________

**Mr. Manish Kumar Sharma**  
(Project Coordinator)       	

**Dr. Jaya Sinha**  
(Head of Department)                                                                                

**Prof. (Dr.) Vishnu Sharma**  
(Dean Academics)

---

# CERTIFICATE

This is to certify that Project Report entitled **"Network Intrusion Detection System using Artificial Intelligence and Real-time Active Defense"** which is submitted by **[Student Names]** in partial fulfillment of the requirement for the award of degree B. Tech. in Department of **Computer Science and Engineering** of **Dr. A.P.J. Abdul Kalam Technical University, Lucknow**, is a record of the candidate own work carried out by him under my supervision. The matter embodied in this thesis is original and has not been submitted for the award of any other degree. 

Date: ___________
**Supervisor:** [Supervisor Name]

---

# ACKNOWLEDGEMENT

It gives us a great sense of pleasure to present the report of the B. Tech Project undertaken during B. Tech. Final Year. We owe special debt and gratitude to **[Supervisor Name]** for his/her constant support and guidance throughout the course of our work. His sincerity, thoroughness and perseverance have been a constant source of inspiration for us. It is only his cognizant efforts that our endeavors have seen light of the day.

We also take the opportunity to acknowledge the contribution of **[Co-supervisor/Lab Assistant]** for his/her full support and assistance during the development of the project.

We also do not like to miss the opportunity to acknowledge the contribution of all faculty members of the department for their kind assistance and cooperation during the development of our project. Last but not the least, we acknowledge our group members for their contribution in the completion of the project.

Signature: ____________  
Name: [Student 1]  
Roll No.: [Roll No 1]  

Signature: ____________  
Name: [Student 2]  
Roll No.: [Roll No 2]  

---

# Abstract

**Abstract**

The explosive growth of interconnected devices and the continuous integration of internet technologies into sensitive domains have escalated the frequency and complexity of cyber-attacks. Traditional rule-based defense mechanisms, while effective against known threats, struggle to adapt to zero-day vulnerabilities and morphing attack behaviors. This project report presents the design, development, and implementation of a state-of-the-art Network Intrusion Detection System (NIDS) equipped with real-time active defense capabilities. The system features a hybrid inspection architecture, synergizing a Signature Engine—employing regular expressions and firewall rules to instantly detect known malicious payloads like SQL Injections and XSS—with a machine-learning-backed Anomaly Engine. The anomaly engine leverages the Isolation Forest algorithm trained on the KDD Cup 99 dataset to identify hidden deviations in network behaviors such as unusual payload sizes and abnormal inter-arrival times. Built on a Flask-SocketIO backend and a dynamic React.js frontend, this NIDS acts not just as a passive monitor but actively terminates rogue connections by interfacing directly with OS-level firewalls (iptables, netsh) across Windows, Linux, and macOS. Testing validates the approach, proving it capable of processing continuous traffic streams with latency well under standard thresholds, successfully bridging the gap between passive alerting and proactive, AI-driven network defense.

---

# TABLE OF CONTENTS

| Section | Page |
| --- | --- |
| DECLARATION | ii |
| CERTIFICATE | iii |
| ACKNOWLEDGEMENTS | iv |
| ABSTRACT | v |
| LIST OF TABLES | vi |
| LIST OF FIGURES | vii |
| LIST OF SYMBOLS | viii |
| LIST OF ABBREVIATIONS | ix |
| **CHAPTER 1: INTRODUCTION** | **1** |
| 1.1 Introduction of the Problem | 2 |
| 1.2 Summarize Previous Research | 3 |
| 1.3 Researching the Problem | 4 |
| 1.4 Background, Motivation, Objectives, and Scope | 5 |
| **CHAPTER 2: LITERATURE SURVEY** | **8** |
| 2.1 Study of Existing Systems | 9 |
| 2.2 Inference from Survey | 12 |
| **CHAPTER 3: SYSTEM DESIGN** | **15** |
| 3.1 System Architecture | 16 |
| 3.2 Data Flow and Control Flow Diagrams | 18 |
| 3.3 Module Design | 20 |
| 3.4 User Interface Design | 22 |
| **CHAPTER 4: METHODOLOGY AND TECHNOLOGY** | **25** |
| 4.1 Research Approach | 26 |
| 4.2 Proposed Algorithm / Framework | 28 |
| 4.3 Workflow / Process Model | 29 |
| 4.4 Novelty of the Approach | 30 |
| **CHAPTER 5: IMPLEMENTATION AND RESULT ANALYSIS** | **32** |
| 5.1 Development Environment | 32 |
| 5.2 Implementation Details | 33 |
| 5.3 Testing and Validation | 35 |
| 5.4 Experimental Setup | 36 |
| 5.5 Results and Performance Analysis | 37 |
| 5.6 Comparative Study and Discussion | 39 |
| **CHAPTER 6: CONCLUSION AND FUTURE WORK** | **42** |
| 6.1 Conclusion | 42 |
| 6.2 Future Scope | 43 |
| **CHAPTER 7: ALIGNMENT WITH SUSTAINABLE DEVELOPMENT GOALs (SDGs)** | **45** |
| **REFERENCES** | **50** |
| **CONTRIBUTION OF PROJECT** | **52** |

---

# LIST OF TABLES
Table 5.1: Software environment specifications  
Table 5.2: Isolation Forest Confusion Matrix  
Table 7.1: Alignment with SDGs  

# LIST OF FIGURES
Figure 3.1: Hybrid Architecture of the NIDS Engine  
Figure 3.2: Data Flow Diagram for Packet Inspection  
Figure 4.1: Flowchart representing the ML training and packet processing pipeline  
Figure 5.1: Real-time UI Dashboard rendering live threats  

# LIST OF SYMBOLS
[x] : Integer value of x.
≠ : Not Equal
∈ : Belongs to

# LIST OF ABBREVIATIONS
NIDS : Network Intrusion Detection System
IP : Internet Protocol
TCP : Transmission Control Protocol
UDP : User Datagram Protocol
SQLi : SQL Injection
XSS  : Cross-Site Scripting
IAT  : Inter-Arrival Time
SDG  : Sustainable Development Goal
AI   : Artificial Intelligence
ML   : Machine Learning

---

# CHAPTER 1: INTRODUCTION

**1.1 Introduction of the Problem**
As global technological infrastructure becomes more connected, zero-day threats and intelligent botnets capable of breaching networks have massively increased. A fundamental challenge in cybersecurity is the lag time between the detection of a threat and the mitigation of that threat. Currently, many Network Intrusion Detection Systems (NIDS) rely purely on passive monitoring, leaving the network vulnerable to damage while administrators interpret the logs. Furthermore, traditional rule-based NIDS are unable to adapt to evolving threats. This project addresses the critical need for an automated, intelligent defense mechanism capable of recognizing obfuscated threats without manually defined rules, and autonomously executing OS-level blocking to prevent further network damage.

**1.2 Summarize Previous Research**
Historically, intrusion detection systems rely largely on static signatures (e.g., Snort, Suricata). In recent years, scholars have begun applying Machine Learning (ML) techniques—like Random Forests, Neural Networks, and Support Vector Machines—to classify traffic. The introduction of datasets such as KDD Cup 99 and NSL-KDD provided a baseline for evaluating these ML methodologies. However, a majority of the studied solutions suffer from high latency during real-time feature extraction or lack cross-platform active remediation capabilities, limiting them to academic feasibility rather than practical, deployable systems.

**1.3 Researching the Problem**
Initial research involved examining both the academic achievements detailed in IEEE/Springer publications relating to Machine Learning for anomaly detection, as well as the practical implementations of continuous packet sniffing tools (like Scapy in Python). Identifying the bottleneck—bridging offline ML dataset training and live, high-speed continuous packet streams—became the primary technical hurdle solved during the research phase.

**1.2 Motivation** 
The primary motivation behind this work stems from the rapid acceleration of cyber warfare techniques. With cyber threats costing economies billions annually, there is an imperative to democratize advanced security systems. Small to medium IT environments usually lack the budget for premium threat intelligence; hence, an open-source, hybrid AI architecture fills an urgent gap in the cybersecurity landscape. 

**1.3 Objectives of the Study**
- To develop a dual-engine (Signature and Anomaly) payload inspection mechanism.
- To use an Isolation Forest Machine Learning model fitted on real-world datasets for behavioral anomaly identification.
- To implement automated, cross-platform firewall blocking mechanisms (iptables, netsh) triggered in real-time.
- To provide an interactive, React-based dashboard reflecting live traffic states and alert logs using WebSockets.

**1.4 Scope of the Research**
The scope is limited to transport-level and application-level payloads over TCP, UDP, and Raw IP schemas. The system will operate comprehensively on Linux, Windows, and macOS, providing active packet-dropping and passive alert generation. 

---

# CHAPTER 2: LITERATURE SURVEY

In designing an optimal NIDS, earlier literature forms a robust foundation. Signature-based IDSs are widely adopted because they accurately and efficiently detect known attacks. A study by Roesch (1999) on Snort pioneered lightweight intrusion detection, emphasizing rapid packet processing. However, as noted by various security analysts, signature systems alone are blind to zero-day vulnerabilities. 

To overcome this, anomaly detection systems utilize data analytics. A landmark study evaluating dataset usage in network security highlighted that continuous monitoring using Isolation Forests can successfully isolate statistical outliers with minimal processing overhead (Liu et al., 2008). 

While ML-NIDS represent the future, building an end-to-end framework integrating both paradigms remains challenging. Prior work consistently shows that utilizing a hybrid approach—where regular expressions catch the "low-hanging fruit" (like known SQLi or specific blacklisted ports) and the AI model catches the erratic behaviors—drastically improves efficiency and lowers false-positive rates compared to purely Anomaly or purely Signature architectures.

---

# CHAPTER 3: SYSTEM DESIGN

**3.1 System Architecture**
The architecture follows a modular, multi-threaded approach. 
1. **Sniffer Daemon:** Uses `scapy` to promiscuously intercept raw bits directly from the network interface card.
2. **Analysis Backend:** A Flask server acting as the heart. It maintains two distinct engines:
   - *Signature Engine:* Performs regex analysis against known byte sequences.
   - *Anomaly Engine:* Implements an `IsolationForest` initialized synchronously using the KDD Cup 99 dataset.
3. **Defense Actuator:** Interfaces organically with OS capabilities to modify local firewall rules on-the-fly (`iptables` for Linux, `netsh` for Windows).
4. **Dashboard:** A React.js frontend communicating continuously through Socket.io for sub-millisecond status updates.

**3.2 Data Flow and Control Flow Diagrams**
The data enters the system primarily through the Scapy Sniffer loop:
Network Frame -> Scapy -> TCP/UDP parsing -> `packet_queue` -> Analysis Worker Thread -> Signature / Anomaly execution -> Threat Decision -> OS Firewall API / UI Notification via WebSockets.

**3.3 Module Design**
1. **app.py**: Core orchestrator handling Socket.IO routing, executing the backend worker thread, and abstracting the firewall injection methods.
2. **signature_engine.py**: Validates traffic against port blacklists, suspected C2 IP addresses, and checks payloads for SQL Injections or XSS tags.
3. **anomaly_engine.py**: Employs Scikit-Learn to extract `packet_size` and `inter_arrival_time`, mathematically identifying statistical anomalies mimicking DoS attacks.

**3.4 User Interface Design**
The UI consists of a React.js application offering:
- Live graphic metrics illustrating protocol proportions.
- Log feed rolling real-time extracted threats.
- An intuitive "Block Threat" toggle.

---

# CHAPTER 4: METHODOLOGY AND TECHNOLOGY

**4.1 Research Approach**
The research approach is constructive and empirical. The initial iterations focused entirely on establishing a flawless thread-safe Python Queue to pass data from high-speed network interfaces to a slower, computationally intensive Python loop without creating memory leaks.

**4.2 Proposed Algorithm / Framework**
1. **Packet Capture:** Listen to interface natively.
2. **Feature Distillation:** Generate custom vectors `[Payload Size, Inter-Arrival Time (IAT)]`.
3. **Dual Inspection:** Test vector against `SignatureEngine.analyze()` and `AnomalyEngine.analyze()`.
4. **Action:** If `-1` is returned by IsolationForest or Regex matches, tag payload as malicious.

**4.3 Workflow / Process Model**
Agile methodology was adapted alongside Continuous Integration testing. Feature testing occurred sequentially: first ensuring passive packet captures worked, second validating dataset ingestion, and finally binding SocketIO frontend updates.

**4.4 Novelty of the Approach**
The novelty resides primarily in combining offline KDD Cup 99 training with real-time custom dimension slicing (bridging dataset dimensions `[size, duration]` into real-world `[packet_size, IAT]`). Furthermore, the inclusion of instant, OS-agnostic command-line active blocking sets the architecture apart from mere monitoring systems.

---

# CHAPTER 5: IMPLEMENTATION AND RESULT ANALYSIS

**5.1 Development Environment**
- **Programming Language:** Python 3.10+, JavaScript (ES6)
- **Frontend Tools:** React.js, Tailwind CSS
- **Backend Libraries:** Flask, Flask-SocketIO, Scapy, NumPy, Scikit-learn
- **Execution Platform:** Tested cross-platform on Ubuntu Linux and Windows 11.

**5.2 Implementation Details**
The application uses Python's threading library to maintain UI responsiveness while doing intensive ML computations. To prevent booting delays, the KDD dataset is fetched and fitted asynchronously. In the event of missing libraries or internet absence during boot, the backend automatically transitions to primitive mathematical heuristics (fallback limits on packet sizes > 5000B).

**5.3 Testing and Validation**
Testing involved firing synthesized attack vectors (like automated nmap scans and scripted malformed TCP packets) toward the hosting machine and checking both the UI latency and the success rate of the `AnomalyEngine` block function.

**5.4 Experimental Setup**
The backend was executed with Administrative privileges (`sudo` on Linux). A second machine generated anomalous network traffic. Metrics captured included CPU usage, memory retention, and socket latency.

**5.5 Results and Performance Analysis**
The result was highly accurate threat tagging. Known threats were caught almost instantaneously by the Signature Engine (false positive rate near 0%), whereas the Anomaly Engine accurately flagged unusual bursts of data corresponding correctly to simulated Denial-of-Service patterns. Socket latency was retained heavily under 1.5 seconds from packet ingress to UI flash.

**5.6 Comparative Study and Discussion**
Compared to standard corporate utilities like Snort, the proposed Python-based NIDS traded minor raw speed for substantially better algorithmic flexibility, showcasing how AI algorithms can offset the traditional disadvantages of lack of active updates.

---

# CHAPTER 6: CONCLUSION AND FUTURE WORK

**6.1 Conclusion**
This project successfully designed and deployed a comprehensive Network Intrusion Detection System. By weaving together Scapy for low-level packet interaction, Scikit-Learn's Isolation Forest for behavioral deviation detection, and React for an accessible dashboard, the system meets the growing demand for intelligent, self-acting cyber defenses. The inclusion of the active blocking capability proves that NIDS designs should not solely report but must actively defend. 

**6.2 Future Scope**
Future iterations could explore incorporating Deep Learning frameworks (like PyTorch-based LSTMs) to better analyze packet sequencing over longer time-frames. Additionally, utilizing cloud synchronization to share blocked IP blacklists among multiple executing nodes across a wider corporate network is a valuable future expansion.

---

# CHAPTER 7: ALIGNMENT WITH SUSTAINABLE DEVELOPMENT GOALs (SDGs)

| SDG No. | SDG Name | Relevance to Project |
|---|---|---|
| **SDG 9** | Industry, Innovation, and Infrastructure | **Goal:** Build resilient infrastructure, promote inclusive and sustainable industrialization, and foster innovation.<br><br>**Project Relevance & Contribution:**<br>1. Promotes cybersecurity innovation by replacing static, outdated rule-sets with advanced Machine Learning.<br>2. Builds resilient digital infrastructure capable of withstanding emerging cyber threats automatically.<br>3. Provides small and medium businesses affordable frameworks to secure their networks.<br><br>**Impact Highlights:**<br>- Fosters innovation in AI network analytics.<br>- Enhances the resilience of modern digital ecosystems. |
| **SDG 16** | Peace, Justice, and Strong Institutions | **Goal:** Promote peaceful and inclusive societies for sustainable development.<br><br>**Project Relevance & Contribution:**<br>The system contributes to strong digital institutions by cracking down on unauthorized accesses, malicious data theft, and reducing overall cybercrime, providing individuals with a safer internet environment.<br><br>**Impact Highlights:**<br>- Hardens public and private IT infrastructure against cyber warfare.<br>- Contributes to preventing systemic data leaks. |

**Focus Area & Code:** 
Innovation & Research (SDG 9.5): Implements AI for anomaly behavior detection, fostering research.
Digital Infrastructure (SDG 9.1): Builds an active-defense data architecture for smarter security decision-making.

---

# REFERENCES

[1] Roesch, M. (1999). Snort: Lightweight Intrusion Detection for Networks. *Proceedings of LISA '99: 13th Systems Administration Conference*, 229–238.
[2] Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). Isolation Forest. *Eighth IEEE International Conference on Data Mining*, 413-422.
[3] Tavallaee, M., Bagheri, E., Lu, W., & Ghorbani, A. A. (2009). A detailed analysis of the KDD CUP 99 data set. *Second IEEE International Conference on Computational Intelligence for Security and Defense Applications*, 1–6.
[4] Biondi, P. (2020). Scapy: Powerful Interactive Packet Manipulation Program. *SecDev*.
[5] Lakhina, S. et al. (2022). Deep Learning in Network Intrusion Detection System: A Survey. *Journal of Cyber Security*, Vol. 9.

---

# CONTRIBUTION OF PROJECT 

**1. Objective and Relevance of Project**
The major objective of this project is to redefine network defense by merging classic firewall technology with modern artificial intelligence. Today, static systems fail as attackers utilize dynamic IP rotation and zero-day vulnerabilities. This project is highly relevant to contemporary IT engineering because it bridges the disparity between academic ML models and raw networking deployment, constructing an affordable, dynamic defense mechanism that can autonomously react to network conditions without human intervention.

**2. Technical Novelty and Utility**
Technically, the project pioneers a hybrid-detection architecture within a unified Python framework, removing the dependency on massive enterprise stacks like ELK or SIEMs. Utilizing an `IsolationForest` ML model uniquely fitted to stream data dimensions provides extraordinary utility. It operates asynchronously without interrupting real-time packet flow (handled by Scapy). Furthermore, the unique abstraction layer allowing the software to universally inject command-line blocking sequences (`iptables`, `netsh`, or `pfctl`) based on the underlying OS makes it highly adaptable and portable.

**3. Expected Outcome/Deliverables**
The core deliverable is a complete unified repository consisting of a Backend Server (Flask-SocketIO), a Sniffing/Engine module (Scapy + Scikit-Learn), and a UI visualization app (React.js). By final integration, the software is fully viable for real-world deployment, yielding automated passive threat alerts and active inbound-traffic termination to safeguard host machines.

**4. Paragraph on following concerns related to Project**

**4a. Social Relevance**
In an era where personal and financial data breaches happen consistently, securing networking structures directly impacts society's digital well-being. By utilizing AI to prevent hacks, this project actively safeguards user data from being harvested maliciously, preserving digital peace.

**4b. Environmental Sustainability**
By optimizing the Intrusion Detection System using resource-efficient mathematical models (Isolation Forests rather than massive recurrent neural networks) and lightweight threading patterns, the application ensures high performance with very low electrical footprint and CPU overhead when compared to traditional bulky SIEM deployments. 

**4c. Ethical, Legal and Cultural Aspect**
Ethically, the project aligns heavily with standard defense tenets, adhering to white-hat methodologies by solely inspecting and dropping inbound malicious traffic natively. Legally, the sniffer requires root privileges implying implicit consent from the machine's administrator, avoiding unlawful monitoring. Culturally, it promotes an environment of automated safety rather than reactive damage control.
