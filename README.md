# CipherCensus

A command-line tool that scans Java projects to find every use of cryptography.
It will flag broken, weak, and quantum-vulnerable algorithms (MD5, SHA-1, RSA, ...)
and generate a prioritized migration report.

**Status: Week 2 of 4** - scans source code, compiled code (including jars), and
config files. Risk rating and reports come in the next weeks.

## What it does now

| Scanner | Looks at | Finds |
|---|---|---|
| `SourceScanner` (JavaParser) | `.java` files | `getInstance(...)` calls on `MessageDigest`, `Cipher`, `KeyPairGenerator`, `KeyGenerator`, `Mac`, `Signature`, `SecretKeyFactory`, `KeyFactory`, `KeyAgreement`, `SSLContext`, `SecureRandom`, plus key sizes set with `initialize(...)` / `init(...)` |
| `BytecodeScanner` (ASM) | `.class`, `.jar`, `.war` (jars inside jars too) | the same calls, read from compiled code, so it also covers libraries you only have as jars |
| `ConfigScanner` | `.properties`, `.conf`, `.yml`, `.xml`, `java.security`, ... | SSL/TLS protocol versions (`SSLv3`, `TLSv1`, `TLSv1.2`, ...) |

Why scan both source and bytecode? The compiler replaces constants with their values, so
`getInstance(ALGO)` is `<dynamic: ALGO>` in source but a clear `SHA-1` in bytecode.
If the algorithm comes from a method parameter or a variable, bytecode scanning reports
`<dynamic>` (following data flow is out of scope for now).

Config lines that belong to a `...disabledAlgorithms` setting are ignored, because they
list protocols that are switched off, which is good, not a finding.

## Requirements

- Java 17+
- Maven 3.8+

## Build and test

```bash
mvn test
```

## Run

PowerShell (Windows) needs quotes around the argument:

```powershell
mvn compile exec:java "-Dexec.args=src/test/resources/samples"
```

Mac / Linux:

```bash
mvn compile exec:java -Dexec.args="src/test/resources/samples"
```

Point it at a project folder, a folder of compiled classes (`target/classes`), or a folder with jars.

Example output on the included samples:

```
Found 11 crypto usage(s).

Source code (.java): 8
  ...BadCrypto.java:11  MessageDigest  MD5
  ...BadCrypto.java:26  KeyPairGenerator  RSA (1024-bit)
  ...DynamicCrypto.java:10  MessageDigest  <dynamic: ALGO>
  ...

Compiled code (.class / .jar): 0

Config files: 3
  ...app.properties:2  TLS config  TLSv1
  ...app.properties:3  TLS config  SSLv3
```

## Project layout

```
src/main/java/.../Main.java             entry point (takes a folder path)
src/main/java/.../Finding.java          one result: origin, location, line, api, algorithm, key size
src/main/java/.../CryptoApis.java       the list of crypto classes we look for
src/main/java/.../SourceScanner.java    JavaParser scanner for .java files
src/main/java/.../BytecodeScanner.java  ASM scanner for .class files and jars
src/main/java/.../ConfigScanner.java    TLS/SSL protocol scanner for config files
src/test/resources/samples/             deliberately weak crypto used by the tests
```

## Roadmap

- [x] Week 1: scan source code
- [x] Week 2: scan bytecode and jars (ASM), config files
- [ ] Week 3: risk rules and migration suggestions
- [ ] Week 4: CLI polish, HTML/JSON reports, scan real open-source projects
