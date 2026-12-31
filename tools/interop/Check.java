import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import java.io.File;

/**
 * Validates PDF files with the European Commission's DSS library, offline.
 *
 * <p>Usage: java -cp 'lib/*' Check.java root.pem file.pdf [password] ...
 */
public class Check {
    public static void main(String[] args) throws Exception {
        var trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(DSSUtils.loadCertificate(new File(args[0])));
        var verifier = new CommonCertificateVerifier();
        verifier.setTrustedCertSources(trusted);
        verifier.setAIASource(null); // everything needed must be inside the file
        for (int i = 1; i < args.length; i++) {
            String[] parts = args[i].split("::", 2);
            DSSDocument document = new FileDocument(parts[0]);
            var validator = SignedDocumentValidator.fromDocument(document);
            validator.setCertificateVerifier(verifier);
            if (parts.length == 2) {
                ((eu.europa.esig.dss.pades.validation.PDFDocumentValidator) validator)
                    .setPasswordProtection(parts[1].toCharArray());
            }
            SimpleReport report = validator.validateDocument().getSimpleReport();
            var name = new File(parts[0]).getName();
            for (String id : report.getSignatureIdList()) {
                System.out.printf("%s signature %s %s %s %s%n", name, report.getIndication(id),
                    report.getSubIndication(id), report.getSignatureFormat(id),
                    report.getAdESValidationErrors(id));
            }
            for (String id : report.getTimestampIdList()) {
                System.out.printf("%s timestamp %s %s%n", name, report.getIndication(id),
                    report.getSubIndication(id));
            }
        }
    }
}
