package wutil

import (
	"fmt"
	"strings"
	"unsafe"

	"github.com/kane601/go-w32"
	"golang.org/x/sys/windows"
)

func WindowCertContextToW32(CertContext *windows.CertContext) *w32.CERT_CONTEXT {
	return (*w32.CERT_CONTEXT)(unsafe.Pointer(CertContext))
}

func W32CertContextToWindow(CertContext *w32.CERT_CONTEXT) *windows.CertContext {
	return (*windows.CertContext)(unsafe.Pointer(CertContext))
}

func SmartSelfSignFile(certName, url, container, file string) (err error) {
	sha256 := IsHighWin7Sp1()
	cert, err := GetOrCreateCertToStore(certName, url, container, IsHighWin7Sp1())
	if err != nil {
		return
	}
	defer w32.CertFreeCertificateContext(cert)
	if !SignFile(file, cert, sha256) {
		err = fmt.Errorf("%s sign %s fail", certName, file)
	}
	return
}

func GetOrCreateCertToStore(name, url, container string, sha256 bool) (cert *w32.CERT_CONTEXT, err error) {
	certSubject := "CN = " + name
	cert, err = FindCertFromStore(certSubject, "TrustedPublisher")
	if err == nil {
		return
	}

	cert, err = CreateX509Cert(certSubject, name, container, url, sha256)
	if err != nil {
		return
	}
	err = AddCertToStore(cert, "Root", name)
	if err != nil {
		w32.CertFreeCertificateContext(cert)
		return
	}
	err = AddCertToStore(cert, "TrustedPublisher", name)
	if err != nil {
		w32.CertFreeCertificateContext(cert)
		return
	}
	return
}

func DeleteCertFromStore(certSubject, storeName string) (err error) {
	for {
		pCertContext, e := FindCertFromStore(certSubject, storeName)
		if e != nil {
			break
		}
		err = windows.CertDeleteCertificateFromStore(W32CertContextToWindow(pCertContext))
		windows.CertFreeCertificateContext(W32CertContextToWindow(pCertContext))
		if err != nil {
			break
		}
	}
	return
}

func HasTrustCert(certSubject string) bool {
	return HasCert(certSubject, "TrustedPublisher")
}

func HasCert(certSubject, storeName string) bool {
	cert, err := FindCertFromStore(certSubject, storeName)
	if err != nil {
		return false
	}
	w32.CertFreeCertificateContext(cert)
	return true
}

func FindCertFromStore(certSubject, storeName string) (pCertContext *w32.CERT_CONTEXT, err error) {
	hStore, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, windows.X509_ASN_ENCODING, 0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, w32.StringToUTF16Ptr(storeName))
	if err != nil {
		return
	}
	defer windows.CertCloseStore(hStore, 0)

	buf, err := w32.CertStrToNameRaw(windows.X509_ASN_ENCODING, certSubject, w32.CERT_X500_NAME_STR)
	if err != nil {
		fmt.Println(err)
		return
	}

	findData := &w32.CERT_NAME_BLOB{
		CbData: w32.DWORD(len(buf)),
		PbData: w32.SpliceToPtr(buf),
	}
	pWinCertContext, err := windows.CertFindCertificateInStore(hStore, windows.X509_ASN_ENCODING, 0, windows.CERT_FIND_SUBJECT_NAME, unsafe.Pointer(findData), nil)
	pCertContext = WindowCertContextToW32(pWinCertContext)
	return
}

func CreateX509Cert(certSubject, altName, keyContainer, policyQualifier string, sha256 bool) (pCertContext *w32.CERT_CONTEXT, err error) {
	var certExtension [3]w32.CERT_EXTENSION

	//code signing key usage
	usageIdentifier := w32.StringToPtr(w32.SZOID_PKIX_KP_CODE_SIGNING)
	certEnhKeyUsage := w32.CERT_ENHKEY_USAGE{
		CUsageIdentifier:     1,
		RgpszUsageIdentifier: &usageIdentifier,
	}
	pbEnhKeyUsage, err := w32.CryptEncodeObjectRaw(windows.X509_ASN_ENCODING, w32.X509_ENHANCED_KEY_USAGE, unsafe.Pointer(&certEnhKeyUsage))
	if err != nil {
		return
	}
	certExtension[0].PszObjId = w32.StringToPtr(w32.SZOID_ENHANCED_KEY_USAGE)
	certExtension[0].FCritical = 1 // only allow code signing
	certExtension[0].Value.CbData = w32.DWORD(len(pbEnhKeyUsage))
	certExtension[0].Value.PbData = w32.SpliceToPtr(pbEnhKeyUsage)

	// Alternate Name (URL)
	certAltNameInfo := w32.CERT_ALT_NAME_INFO{
		CAltEntry: 1,
		RgAltEntry: &w32.CERT_ALT_NAME_ENTRY{
			DwAltNameChoice: w32.CERT_ALT_NAME_URL,
		},
	}
	w32.UnionSetMemWStr(unsafe.Pointer(&certAltNameInfo.RgAltEntry.Union), altName)

	pbAltNameInfo, err := w32.CryptEncodeObjectRaw(windows.X509_ASN_ENCODING, w32.X509_ALTERNATE_NAME, unsafe.Pointer(&certAltNameInfo))
	if err != nil {
		return
	}
	certExtension[1].PszObjId = w32.StringToPtr(w32.SZOID_SUBJECT_ALT_NAME)
	certExtension[1].FCritical = 0
	certExtension[1].Value.CbData = w32.DWORD(len(pbAltNameInfo))
	certExtension[1].Value.PbData = w32.SpliceToPtr(pbAltNameInfo)

	// Set the CPS Certificate Policies field - this enables the "Issuer Statement" button on the cert
	szPolicyQualifier := w32.StringToSplice(policyQualifier)
	certCPSValue := w32.CERT_NAME_VALUE{
		DwValueType: w32.CERT_RDN_IA5_STRING,
		Value: w32.CERT_RDN_VALUE_BLOB{
			CbData: w32.DWORD(len(szPolicyQualifier)),
			PbData: w32.SpliceToPtr(szPolicyQualifier),
		},
	}
	pbPolicyQualifier, err := w32.CryptEncodeObjectRaw(windows.X509_ASN_ENCODING, w32.X509_NAME_VALUE, unsafe.Pointer(&certCPSValue))
	if err != nil {
		return
	}
	certPolicyQualifier := w32.CERT_POLICY_QUALIFIER_INFO{
		PszPolicyQualifierId: w32.StringToPtr(w32.SZOID_PKIX_POLICY_QUALIFIER_CPS),
		Qualifier: w32.CRYPT_OBJID_BLOB{
			CbData: w32.DWORD(len(pbPolicyQualifier)),
			PbData: w32.SpliceToPtr(pbPolicyQualifier),
		},
	}
	certPolicyInfo := w32.CERT_POLICY_INFO{
		PszPolicyIdentifier: w32.StringToPtr("1.3.6.1.5.5.7.2.1"),
		CPolicyQualifier:    1,
		RgPolicyQualifier:   &certPolicyQualifier,
	}
	certPolicyInfoArray := w32.CERT_POLICIES_INFO{
		CPolicyInfo:  1,
		RgPolicyInfo: &certPolicyInfo,
	}
	pbPolicyInfo, err := w32.CryptEncodeObjectRaw(windows.X509_ASN_ENCODING, w32.X509_CERT_POLICIES, unsafe.Pointer(&certPolicyInfoArray))
	if err != nil {
		return
	}
	certExtension[2].PszObjId = w32.StringToPtr(w32.SZOID_CERT_POLICIES)
	certExtension[2].FCritical = 0
	certExtension[2].Value.CbData = w32.DWORD(len(pbPolicyInfo))
	certExtension[2].Value.PbData = w32.SpliceToPtr(pbPolicyInfo)

	certExtensionsArray := w32.CERT_EXTENSIONS_ARRAY{
		CExtension:  w32.DWORD(len(certExtension)),
		RgExtension: &certExtension[0],
	}

	//acquire key container
	var hCSP windows.Handle
	if nil != windows.CryptAcquireContext(&hCSP, &windows.StringToUTF16(keyContainer)[0], nil, windows.PROV_RSA_FULL, windows.CRYPT_MACHINE_KEYSET|windows.CRYPT_SILENT) {
		err = windows.CryptAcquireContext(&hCSP, &windows.StringToUTF16(keyContainer)[0], nil, windows.PROV_RSA_FULL, windows.CRYPT_NEWKEYSET|windows.CRYPT_MACHINE_KEYSET|windows.CRYPT_SILENT)
	}
	if err != nil {
		return
	}
	defer windows.CryptReleaseContext(hCSP, 0)

	// Generate key pair (0x0400XXXX = RSA 1024 bit)
	hKey, err := w32.CryptGenKey(w32.HANDLE(hCSP), windows.AT_SIGNATURE, 0x04000000|windows.CRYPT_EXPORTABLE)
	if err != nil {
		return
	}
	defer w32.CryptDestroyKey(hKey)

	// Set the subject
	pbCertSubject, err := w32.CertStrToNameRaw(windows.X509_ASN_ENCODING, certSubject, w32.CERT_X500_NAME_STR)
	if err != nil {
		return
	}
	SubjectIssuerBlob := w32.CERT_NAME_BLOB{
		CbData: w32.DWORD(len(pbCertSubject)),
		PbData: w32.SpliceToPtr(pbCertSubject),
	}

	// Prepare key provider structure for self-signed certificate
	KeyProvInfo := w32.CRYPT_KEY_PROV_INFO{
		PwszContainerName: w32.StringToUTF16Ptr(keyContainer),
		DwProvType:        windows.PROV_RSA_FULL,
		DwFlags:           windows.CRYPT_MACHINE_KEYSET,
		DwKeySpec:         windows.AT_SIGNATURE,
	}

	// Prepare algorithm structure for self-signed certificate
	var algorithmID uintptr
	if sha256 {
		algorithmID = w32.StringToPtr(w32.SZOID_RSA_SHA256RSA)
	} else {
		algorithmID = w32.StringToPtr(w32.SZOID_RSA_SHA1RSA)
	}
	SignatureAlgorithm := w32.CRYPT_ALGORITHM_IDENTIFIER{
		PszObjId: algorithmID,
	}

	// Create self-signed certificate
	sExpirationDate := w32.SYSTEMTIME{
		Year:      2029,
		Month:     1,
		DayOfWeek: 1,
		Day:       1,
	}
	pCertContext, err = w32.CertCreateSelfSignCertificate(0,
		&SubjectIssuerBlob, 0, &KeyProvInfo, &SignatureAlgorithm, nil, &sExpirationDate, &certExtensionsArray)
	return
}

// name "Easeus"
func AddCertToStore(pCertContext *w32.CERT_CONTEXT, wszStoreName, friendlyName string) (err error) {

	hSystemStore, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, windows.X509_ASN_ENCODING,
		0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, w32.StringToUTF16Ptr(wszStoreName))
	if err != nil {
		return
	}
	defer windows.CertCloseStore(hSystemStore, 0)

	friendlyNameByte := w32.StringToUTF16Splice(friendlyName)
	friendlyNameNameBlob := w32.CRYPT_DATA_BLOB{
		CbData: w32.DWORD(len(friendlyNameByte)),
		PbData: w32.SpliceToPtr(friendlyNameByte),
	}

	err = w32.CertSetCertificateContextProperty(pCertContext, w32.CERT_FRIENDLY_NAME_PROP_ID, 0, uintptr(unsafe.Pointer(&friendlyNameNameBlob)))
	if err != nil {
		return
	}
	return w32.CertAddCertificateContextToStore(w32.HANDLE(hSystemStore), pCertContext, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil)
}

func SignFile(wszFileName string, pCertContext *w32.CERT_CONTEXT, sha256 bool) (b bool) {
	wszFileName = strings.ReplaceAll(wszFileName, "/", "\\")
	signerFileInfo := w32.SIGNER_FILE_INFO{
		CbSize:       w32.DWORD(unsafe.Sizeof(w32.SIGNER_FILE_INFO{})),
		PwszFileName: w32.StringToUTF16Ptr(wszFileName),
	}

	dwIndex := w32.DWORD(0)
	signerSubjectInfo := w32.SIGNER_SUBJECT_INFO{
		CbSize:          w32.DWORD(unsafe.Sizeof(w32.SIGNER_SUBJECT_INFO{})),
		PdwIndex:        &dwIndex,
		DwSubjectChoice: w32.SIGNER_SUBJECT_FILE,
	}
	w32.UnionSetMemUintptr(unsafe.Pointer(&signerSubjectInfo.Union), uintptr(unsafe.Pointer(&signerFileInfo)))

	signerCertStoreInfo := w32.SIGNER_CERT_STORE_INFO{
		CbSize:       w32.DWORD(unsafe.Sizeof(w32.SIGNER_CERT_STORE_INFO{})),
		PSigningCert: pCertContext,
		DwCertPolicy: w32.SIGNER_CERT_POLICY_CHAIN,
	}
	signerCert := w32.SIGNER_CERT{
		CbSize:       w32.DWORD(unsafe.Sizeof(w32.SIGNER_CERT{})),
		DwCertChoice: w32.SIGNER_CERT_STORE,
	}
	w32.UnionSetMemUintptr(unsafe.Pointer(&signerCert.Union), uintptr(unsafe.Pointer(&signerCertStoreInfo)))

	cryptAttribute := [2]w32.CRYPT_ATTRIBUTE{}
	cryptAttribute[0].PszObjId = w32.StringToPtr(w32.SPC_SP_OPUS_INFO_OBJID)
	cryptAttribute[0].CValue = 1
	cryptAttribute[0].RgValue = &w32.CRYPT_INTEGER_BLOB{
		CbData: w32.DWORD(len(w32.SP_OPUS_INFO_DATA)),
		PbData: w32.SpliceToPtr(w32.SP_OPUS_INFO_DATA),
	}
	cryptAttribute[1].PszObjId = w32.StringToPtr(w32.SPC_STATEMENT_TYPE_OBJID)
	cryptAttribute[1].CValue = 1
	cryptAttribute[1].RgValue = &w32.CRYPT_INTEGER_BLOB{
		CbData: w32.DWORD(len(w32.STATEMENT_TYPE_DATA)),
		PbData: w32.SpliceToPtr(w32.STATEMENT_TYPE_DATA),
	}

	cryptAttributesArray := w32.CRYPT_ATTRIBUTES_ARRAY{
		CAttr:  w32.DWORD(len(cryptAttribute)),
		RgAttr: &cryptAttribute[0],
	}

	var algidHash uint32
	if sha256 {
		algidHash = w32.CALG_SHA_256
	} else {
		algidHash = w32.CALG_SHA1
	}
	signerSignatureInfo := w32.SIGNER_SIGNATURE_INFO{
		CbSize:          w32.DWORD(unsafe.Sizeof(w32.SIGNER_SIGNATURE_INFO{})),
		AlgidHash:       algidHash,
		DwAttrChoice:    w32.SIGNER_NO_ATTR,
		PsAuthenticated: &cryptAttributesArray,
	}

	var pSignerContext *w32.SIGNER_CONTEXT
	b = w32.SignerSignEx(0, &signerSubjectInfo, &signerCert, &signerSignatureInfo, nil,
		0, nil, 0, &pSignerContext)
	if b {
		w32.SignerFreeSignerContext(pSignerContext)
	}
	return
}
