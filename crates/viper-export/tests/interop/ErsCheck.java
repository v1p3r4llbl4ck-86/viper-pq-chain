// SPDX-License-Identifier: Apache-2.0
// Interoperability check of `pqcd export ers` (specs/exports.md, ADR-083).
// Needs bcprov, bcpkix and bcutil (jdk18on) on the class path:
//   javac -cp "lib/*" -d out ErsCheck.java
//   java -cp "out:lib/*" ErsCheck <record.ers> <document> <evidence.json> [<a file the record does not cover>]
import java.io.File;
import java.nio.file.Files;
import java.util.Date;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.ers.ERSDataGroup;
import org.bouncycastle.tsp.ers.ERSEvidenceRecord;
import org.bouncycastle.tsp.ers.ERSFileData;
import org.bouncycastle.util.encoders.Hex;

/** Validate an RFC 4998 evidence record with Bouncy Castle: args = record, document, evidence. */
public class ErsCheck {
    public static void main(String[] args) throws Exception {
        java.security.Security.addProvider(new BouncyCastleProvider());
        byte[] der = Files.readAllBytes(new File(args[0]).toPath());
        ERSEvidenceRecord record = new ERSEvidenceRecord(der, new JcaDigestCalculatorProviderBuilder().build());
        // Re-encoding by the library gives the same bytes.
        System.out.println("re-encoded identical: " + java.util.Arrays.equals(der, record.getEncoded()));
        X509CertificateHolder signer = record.getSigningCertificate();
        System.out.println("time-stamp signer: " + signer.getSubject());
        record.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(signer));
        System.out.println("time-stamp signature: valid");
        System.out.println("root: " + Hex.toHexString(record.getPrimaryRootHash()));
        Date now = new Date();
        ERSDataGroup group = new ERSDataGroup(new ERSFileData(new File(args[1])), new ERSFileData(new File(args[2])));
        record.validatePresent(group, now);
        System.out.println("data group (document + evidence): present");
        record.validatePresent(new ERSFileData(new File(args[1])), now);
        System.out.println("document alone: present");
        if (args.length > 3) {
            try {
                record.validatePresent(new ERSFileData(new File(args[3])), now);
                System.out.println("OTHER FILE: present (unexpected)");
                System.exit(2);
            } catch (Exception e) {
                System.out.println("another file: refused (" + e.getMessage() + ")");
            }
        }
        System.out.println("OK");
    }
}
