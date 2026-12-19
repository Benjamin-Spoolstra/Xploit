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
