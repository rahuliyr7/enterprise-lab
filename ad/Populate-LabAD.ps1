<#
  Populate-LabAD.ps1
  Run on DC-01 in an elevated PowerShell. Safe to re-run (idempotent).
  Creates: OUs, security groups, sample users, and a baseline password/lockout GPO.
#>

Import-Module ActiveDirectory
Import-Module GroupPolicy

$domainDN = (Get-ADDomain).DistinguishedName      # e.g. DC=lab,DC=local
$dnsRoot  = (Get-ADDomain).DNSRoot                # lab.local
$corpDN   = "OU=Corp,$domainDN"

# ---------- 1. OUs ----------
function Ensure-OU($name, $path) {
    $dn = "OU=$name,$path"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $name -Path $path -ProtectedFromAccidentalDeletion $true
        Write-Host "Created OU $dn"
    }
}
Ensure-OU "Corp" $domainDN
foreach ($ou in "Users","Computers","Groups","Admins","Disabled") { Ensure-OU $ou $corpDN }

# ---------- 2. Groups ----------
$groups = "HelpDesk","IT-Admins","Sales","HR","Engineering"
foreach ($g in $groups) {
    if (-not (Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $g -GroupScope Global -GroupCategory Security -Path "OU=Groups,$corpDN"
        Write-Host "Created group $g"
    }
}

# ---------- 3. Users ----------
$users = @(
  @{First="Alice";  Last="Nguyen";  Dept="Sales";       Group="Sales"},
  @{First="Brian";  Last="Patel";   Dept="Sales";       Group="Sales"},
  @{First="Carla";  Last="Gomez";   Dept="HR";          Group="HR"},
  @{First="Dev";    Last="Shah";    Dept="Engineering"; Group="Engineering"},
  @{First="Erin";   Last="Walsh";   Dept="Engineering"; Group="Engineering"},
  @{First="Frank";  Last="Osei";    Dept="IT";          Group="HelpDesk"},
  @{First="Grace";  Last="Kim";     Dept="IT";          Group="IT-Admins"},
  @{First="Hector"; Last="Diaz";    Dept="HR";          Group="HR"},
  @{First="Isha";   Last="Rao";     Dept="Sales";       Group="Sales"},
  @{First="Jamal";  Last="Brown";   Dept="Engineering"; Group="Engineering"}
)

# Lab-only starting password; users must change at first logon. Do NOT commit a real password to git.
$tempPw = Read-Host "Temporary password for new lab users" -AsSecureString

foreach ($u in $users) {
    $sam = ($u.First.Substring(0,1) + $u.Last).ToLower()
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name "$($u.First) $($u.Last)" -GivenName $u.First -Surname $u.Last `
            -SamAccountName $sam -UserPrincipalName "$sam@$dnsRoot" `
            -Department $u.Dept -Path "OU=Users,$corpDN" `
            -AccountPassword $tempPw -ChangePasswordAtLogon $true -Enabled $true
        Write-Host "Created user $sam"
    }
    Add-ADGroupMember -Identity $u.Group -Members $sam -ErrorAction SilentlyContinue
}

# ---------- 4. Baseline GPO ----------
$gpoName = "Baseline-Password-Lockout"
if (-not (Get-GPO -Name $gpoName -ErrorAction SilentlyContinue)) {
    New-GPO -Name $gpoName | Out-Null
    Write-Host "Created GPO $gpoName"
}
Set-ADDefaultDomainPasswordPolicy -Identity $dnsRoot `
    -MinPasswordLength 12 -ComplexityEnabled $true `
    -LockoutThreshold 5 -LockoutDuration "00:15:00" -LockoutObservationWindow "00:15:00"
New-GPLink -Name $gpoName -Target $corpDN -ErrorAction SilentlyContinue | Out-Null

Write-Host "`nDone. Verify with: Get-ADUser -Filter * -SearchBase '$corpDN' | Select Name,Enabled"
