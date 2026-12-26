# Blank CBOM templates

Empty tables for a Cryptographic Bill of Materials (CBOM). You can fill them in by hand, without any tool.

| File | Content |
|---|---|
| `certin-table8-product.csv` | CERT-In Table 8: 11 elements about the product, and one row for the `List` of all algorithms |
| `certin-table9-algorithms.csv` | CERT-In Table 9, group Algorithms |
| `certin-table9-keys.csv` | CERT-In Table 9, group Keys |
| `certin-table9-protocols.csv` | CERT-In Table 9, group Protocols |
| `certin-table9-certificates.csv` | CERT-In Table 9, group Certificates |
| `sbi-appendix-t.csv` | the SBI form, "Appendix-T" in RFP SBI/CC/DB/DB-Consumer/I&SP/RFP/2026-27/02, page 188 |
| `certin-cbom-templates.xlsx` | all six tables in one Excel workbook |

The field names are spelled exactly as in the CERT-In *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM*, version
2.0, dated 09.07.2025, and in the SBI form. The templates are not from CERT-In, SBI or any other bank, and none of them has
endorsed the templates. Your contract decides what you must send.

## How to fill them in

1. **Choose the form.** Use the SBI form if your contract asks for it. If not, use the five CERT-In files.
2. **Fill in row 2.** Replace everything in `[square brackets]`. Row 2 says which app file the table is about.
3. **Fill in the table.** Add one row for each algorithm, key, protocol and certificate. In the Table 8 file and in the SBI
   form, write next to the names that are already there. Do not change the names in row 3.
4. **Look up each field** in the [field mapping](../field-mapping.md). It says where to find the value in an app file, and
   which values you must know yourself. Table 8 is explained in the [guide](../cert-in-cbom-android-vendors.md), section 2.
5. **Write the cover letter:** [cover letter template](../../cover-letter-template.md). It has the SHA-256 of the app file,
   the version code and the signature. If you filled in the tables by hand, write "filled in by hand" for the tool, delete the
   row about coverage, and describe in part 2 how you made the list.

**Never write the value of a private or secret key into these files.**

## Good to know

- **Excel:** use the workbook if you can. Its cells are text. When Excel opens a CSV file, it can change values: `4.10` becomes
  `4.1`, and dates get another format.
- **Saving a CSV file in Excel:** choose the type "CSV UTF-8 (Comma delimited)".
- **SBI form:** the numbers `1.1`, `1.2` and so on are an addition. The SBI form numbers only the four groups. It has one
  `Details` column, so ask the bank: one summary, or the form repeated for every item?

## Licence

These templates are licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). You may use, change and share them
if you credit the author, Aditya Pise.
