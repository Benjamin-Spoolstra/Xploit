## Best Practices
This tool has a lot of features, so I've taken the time to lay out the best use cases for it. Use this document as a reference for determining the best command combinations if you are stuck.

## Use Case 1 - Resolving Software to Known Exploits
<details>
<summary>Click to expand</summary>

You can use the `-t` flag to specify a piece of software along with its version for best results. The tool will search the local data sources based on which you specify. You can find ExploitDB, Metasploit, or Nuclei script results.

### Searchsploit Example
<img width="1169" height="684" alt="Screenshot 2026-12-18 165825" src="https://github.com/user-attachments/assets/117927c6-ef43-4993-b4d0-9cf07be34c05" />

### Metasploit 
<img width="581" height="317" alt="Screenshot 2026-12-18 165847" src="https://github.com/user-attachments/assets/84db42f5-bbb6-4aa2-b7dc-9b472dcfb9e3" />

</details>

## Use Case 2 - Resolving Common Vulnerability Names to Known Exploits 
<details>
<summary>Click to expand</summary>

You can use the `-n` flag to specify a vulnerability's common name (e.g. `react2shell`, `php2shell`, `Log4j`) to search for results that match that name. The tool will search the local data sources based on which you specify. You can find ExploitDB, Metasploit, or Nuclei script results.

### Searchsploit Example
<img width="601" height="411" alt="Screenshot 2026-12-18 165328" src="https://github.com/user-attachments/assets/6bf3fa06-07ec-415b-9223-7847cb82166b" />

### Metasploit 
<img width="581" height="403" alt="Screenshot 2026-12-18 165349" src="https://github.com/user-attachments/assets/3c670294-294c-4a4e-ba56-14d73114c6ab" />

</details>

## Use Case 3 - Resolving CVE IDs to Known Exploits 
<details>
<summary>Click to expand</summary>

You can use the `-c` flag to specify a CVE ID (e.g. CVE-YEAR-ENTRY) to search for results that match that CVE. The tool will search the local data sources based on which you specify. You can find ExploitDB, Metasploit, or Nuclei script results.

### Searchsploit Example
<img width="542" height="307" alt="Screenshot 2026-12-18 165106" src="https://github.com/user-attachments/assets/2917f2bb-0f71-4248-a623-5633cddda8ff" />

### Metasploit 
<img width="578" height="303" alt="Screenshot 2026-12-18 165123" src="https://github.com/user-attachments/assets/160bbd06-bcb8-41c6-bbc5-7a196941a51b" />

</details>

## Use Case 4 - Resolving CVE IDs to Nuclei Templates
<details>
<summary>Click to expand</summary>

You can use the `-y` flag to specify a search for a local Nuclei template that matches a specified CVE, or a supported common name or software. 

### Nuclei Example
<img width="670" height="236" alt="Screenshot 2026-12-18 163733" src="https://github.com/user-attachments/assets/f4e9fc44-a4ff-4994-a974-b0fa53cddcb4" />

</details>

## Use Case 5 - Resolving CVE IDs to Github Exploits
<details>
<summary>Click to expand</summary>

You can use the `-g` flag to specify a search for a verified Github exploit script that matches a specified CVE, or a supported common name or software. 

### Github Example
<img width="664" height="680" alt="Screenshot 2026-12-18 163830" src="https://github.com/user-attachments/assets/f4641e16-861a-45c5-b02a-58985dd5f877" />

</details>

## Use Case 6 - Resolving Common Vulnerability Names & Software to CVE IDs
<details>
<summary>Click to expand</summary>

You can use the `-r` flag to specify a reverse lookup for a CVE ID that matches the specified common vulnerability name or software. Results are returned based on relevancy, so the top results are the most relevant. I recommend using the `-l` flag to filter results for only the top ones so you get the best results.

### Common Vulnerability Name Example
<img width="331" height="197" alt="Screenshot 2026-12-18 164832" src="https://github.com/user-attachments/assets/8c17952d-4080-47c4-8939-9af8ee8b5019" />

### Software Example
<img width="362" height="195" alt="Screenshot 2026-12-18 172636" src="https://github.com/user-attachments/assets/f86afad8-1456-4c55-8bd4-1644961208c1" />

</details>

## Use Case 7 - Fetching CVE Details
<details>
<summary>Click to expand</summary>

You can use the `-d` flag to initiate a CVE lookup based on a CVE ID. The tool will return results including the CVSS score, bug type, CWE category, and a CISA KEV rating for the CVE that confirms if the vulnerability is being actively exploited.

### CVE Example
<img width="574" height="486" alt="Screenshot 2026-12-18 164904" src="https://github.com/user-attachments/assets/06780917-9263-4e7f-81dc-d6e31a6eb352" />

</details>
