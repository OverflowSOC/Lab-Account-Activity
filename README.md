# Lab-Account-Activity-Objective

Detect unauthorized activities related to accounts in Splunk and develop transformation queries to help uncover actions.


# Splunk data information

mydfir-identity.tgz
Index: identity
Date: 2024-02-10 00:00 to 2024-02-14 00:00
Total events: 247,870
SHA256: 1c82890603554b2329394c5df17ff666718480eb8a8102132e0541972c9de892

## Lab Takeaways

As an analyst, it is crucial to **interpret account-related activities** and quickly identify suspicious patterns by analyzing both **trends** and **surrounding events**.

- If a **password reset/change** is observed, investigate **who performed the change** and whether it was **authorized**.  
  - This is a common activity in large environments, but it should **never be overlooked**.  
  - Always search for the **Logon ID** and review the activity of the source account **15 minutes before and after** the event to detect anomalies.

- **Process creation events** are particularly useful, as they often log **command-line arguments**.  
  - These arguments can reveal the exact processes executed, allowing you to quickly spot **unusual or malicious activity**.

- **Privileged accounts** require constant monitoring.  
  - Regularly review accounts added to **highly privileged groups** to ensure all changes are **legitimate and authorized**.

---

✅ The key takeaway: Always think in terms of **context**. Individual events may look normal, but by examining the **bigger picture**, you can uncover potentially malicious activity that would otherwise remain hidden.

## Lab Answers

1. **What account was created by the user administrator? What was the date & time (UTC)?**  
   - Account created: `sql_admin`  
   - Date & time: `2024-02-11 16:11:14 UTC`

2. **Who created the account administrator?**  
   - Account: `schan` created the account `administrator`

3. **What was the full command that the user administrator ran to create the account?**  
   - Command: `net user sql_admin P@ssw0rd! /add`

4. **What is the password of the account that was created?**  
   - Password: `P@ssw0rd!`

5. **There was a password reset attempt for the newly created account, what was the date & time of this event (UTC)?**  
   - Password reset date & time: `2024-02-11 16:11:14 UTC`

6. **What group was this new account added to?**  
   - Group: `Administrators`

   
### Identify Event IDs for Account Creation

I began by searching for Windows Security event IDs related to **account creation**. I consulted **Ultimate Windows Security**, which documents **Event ID 4720** (“A user account was created”) under the **Security** event log.

<img width="1091" height="218" alt="1" src="https://github.com/user-attachments/assets/809f306e-1ecd-46c1-aff1-fc3ac738feb4" />

From the description, I focused on two key fields:
- **Subject** — identifies **who performed** the action (the account that created the user).
- **Logon ID** — the session identifier tied to the creator’s logon. I use this to pivot and search for all activity **during that specific logon session**, which is critical context in investigations.

> **Why this matters:** Pivoting on **Logon ID** helps me build a timeline of actions before and after the account creation to confirm legitimacy or uncover additional suspicious behavior.


<img width="727" height="373" alt="2" src="https://github.com/user-attachments/assets/8c676e5e-e8ba-4510-9a5e-8b0ef16f885f" />

### Review the **New Account** and **Attributes** Sections

From the Windows Event ID 4720 documentation:

- The **New Account** section contains details about the **account that was created**.  
  - The **Account Name** field specifically tells us the username of the new account.  
- The **Attributes** section shows the **options or configurations** applied to the new account (e.g., password settings, account flags).

With this knowledge, I moved to **Splunk** and searched for this event ID to identify the account creation activity.


<img width="776" height="645" alt="3" src="https://github.com/user-attachments/assets/3198efb5-dda7-4f8c-9cd8-fccff6a8b7b5" />

Query: index=identity EventId=4720 (Note: this won't work because Windows Event ID has a field name of EventCode rather than Event ID.) 
We should then use this query: index=identity EventCode=4720

Note: The name of this field can differ across environments. Always verify the existing field names in your specific environment and use the appropriate field name that corresponds to the event ID.

<img width="755" height="144" alt="4" src="https://github.com/user-attachments/assets/6603827c-510e-4406-a69a-365e1f516325" />

We have a total of 21 events. Since the first question specifically mentions the user administrator, narrow our search query to include administrator.

Query: index=identity EventCode=4720 administrator


<img width="752" height="164" alt="5" src="https://github.com/user-attachments/assets/509b08c2-2b38-4db4-93b1-ea62d2de492c" />

We have 2 events. Looking at the first event from the top. The user administrator created a new account named sql_admin on MyPC01 at 2024-02-11 16:11:14 UTC. This event also includes the logon ID. If suspicious activity is suspected, this logon ID can be searched across the data to see what other activity the user administrator performed during that login session.

<img width="752" height="499" alt="6" src="https://github.com/user-attachments/assets/5ea7ec49-cc4c-40cc-80b3-e6acd41263d3" />

### 🔎 Important Note: Account Domain Context

When performing account investigations, **always check the `Account Domain` field** to understand where the account resides.  

In this scenario:
- The newly created account was **`sql_admin`**.  
- Its **Account Domain** value is **`MYPC01`**, not **`MAPLE`**.  

👉 This tells us that **`sql_admin` was created as a LOCAL account on the computer `MYPC01`**, rather than being a **DOMAIN account** under `MAPLE`.

This distinction is critical because:
- **Local accounts** only exist on the specific machine they were created on.  
- **Domain accounts** are centrally managed in Active Directory and can access multiple systems.  

Therefore, the attacker (or insider) likely created a **local privileged account** to maintain persistence on `MYPC01`.

### 📝 Event Analysis: Account Creation  

Looking at the other event:  

- **Subject (Who performed the action):** `schan`  
- **New Account (Created):** `administrator`  
- **System:** `MSADDC`  
- **Date & Time (UTC):** `2024-02-11 03:34:10`  

👉 This confirms that the user **schan** was responsible for creating the **administrator** account on the domain controller **MSADDC** at the specified time.  

This action is highly suspicious, as creating an `administrator` account directly on a domain controller could indicate an attempt to escalate privileges or establish persistence in the environment.

<img width="757" height="513" alt="Capture d’écran 2025-09-01 150348" src="https://github.com/user-attachments/assets/3024979d-da0c-42ea-bbd9-bed4a39a1446" />

### 🔍 Process Creation Analysis (sql_admin & administrator)

Since our focus is on the **sql_admin** account (and also the **administrator** account that created it), we examine all **process creation events** tied to them.  

- **Relevant Event IDs:**  
  - **Sysmon Event ID 1** → Process creation events  
  - **Windows Security Event Code 4688** → Process creation events  

For this lab, we are leveraging **Sysmon Event ID 1**.

---

### 📊 Splunk Query
```spl
index=identity EventID=1 sql_admin administrator 
| stats count by _time, user, Computer, ParentImage, ParentCommandLine, Image, CommandLine 
| sort +_time
```
<img width="758" height="156" alt="8 1" src="https://github.com/user-attachments/assets/c21a089e-ed2f-4413-83e6-748887d3b99a" />

We see the commands ran by the user administrator and how it created the sql_admin account. On 2024-02-11 16:11:14 the administrator account ran a net command to create the user sql_admin with a password of P@ssw0rd!, and a second net command was executed to add the account to a local group called Administrators at 16:11:35.

<img width="1363" height="611" alt="8" src="https://github.com/user-attachments/assets/27dcf4f7-44b4-45d2-9985-2e7284aa484a" />

Whenever an account has their password changed or reset, it will generate an Event Code of 4724 under Security. This is important to know when investigating brute force related activities, as a password change could be the reason for failed login attempts.

Query: index=identity EventCode=4724 sql_admin administrator

<img width="750" height="161" alt="9" src="https://github.com/user-attachments/assets/be992e6c-0532-41ac-b772-18cb9fd741ef" />

We see 1 event that occurred on 2024-02-11 16:11:14 where an attempt was made to reset an account’s password. Under Subject, we see the account administrator trying to reset the target account’s password, which is sql_admin on MYPC01.

<img width="695" height="463" alt="10" src="https://github.com/user-attachments/assets/db471a30-373b-496b-a7de-b9387ef4105d"  />


  To check what groups the newly created account was added to, we can look at the Event ID 4732 or by looking at process creations using the Event ID 1 for Sysmon or Event Code 4688 under Security for Windows to view command line arguments as this may contain activities related to group modifications. Earlier, we saw that the administrator user ran a net command to add the sql_admin account to the local group Administrators. We will search for only EventCode 4732 to see what groups the newly account was added to.
Query: index=identity EventCode=4732

<img width="648" height="171" alt="11" src="https://github.com/user-attachments/assets/5b81931d-c7b5-4a4d-96f6-b4f33a6b659d" />

We have a total of 24 events – looking at the first event at the top. This can be read by looking at the Subject, where the Account Name of Administrator added the Member blank to the Builtin group named Remote Desktop Users.


<img width="638" height="432" alt="12" src="https://github.com/user-attachments/assets/b0a720d6-ce68-4204-861e-b7e30d412e42" />

Although the Member Account Name is blank, we can look at the Security ID, which ends in 1123. Security IDs (SIDs) are unique IDs given to an account as an identifier. If we look at the Security ID under the Subject, we see the same Security ID as the Member We can safely assume this indicates the account Administrator added itself to the built-in group called Remote Desktop Users.

To see what other activity this account had done, we can search across our data using the Logon ID.

Query: index=identity 0x16F1DC7

<img width="603" height="118" alt="13" src="https://github.com/user-attachments/assets/e8a21c47-b869-4589-94d7-9ce0240abf5f" />

We get 31 events and if we take a look at the EventCode, we see that this particular logon session had generated 8 unique Event Codes. 

<img width="761" height="429" alt="14" src="https://github.com/user-attachments/assets/d1c3f8cc-842b-4872-9b36-e26ffd2f3258" />

Then, filter for sql_admin using EventCode=4732 to see all of the groups this account had been added to.

Query: index=identity EventCode=4732 sql_admin

<img width="487" height="136" alt="15" src="https://github.com/user-attachments/assets/32676956-cd8a-40a5-a413-50820daa710f" />

### 📌 Observation: No Process Creation Events Found  

When running the query for **sql_admin** and **administrator**, we received **0 events**.  

---

### ⚠️ Possible Reasons
1. **Forensic countermeasures** → The record may have been deliberately deleted by the attacker.  
2. **Logging disabled** → Sysmon or Security auditing may not have been configured properly.  
3. **Delayed ingestion** → Logs might not have reached the SIEM at the time of investigation.  

---

### ✅ Key Point
Even though we didn’t find results for this specific query, we were still able to capture **process creation activity** for the account using **Event ID 1 (Sysmon)** earlier.  
- This confirmed the creation of the account.  
- It also revealed that the **sql_admin** account was added to the **Administrators group**, which is a **highly privileged action**.  

---

🔎 **Takeaway:** In investigations, gaps in logging are common. Always document what you were able to confirm (sql_admin creation + group membership) and what may have been missed due to missing or tampered logs.

