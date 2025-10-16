package w32

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	modcrypt32 = syscall.NewLazyDLL("crypt32.dll")

	procCryptEncodeObject                 = modcrypt32.NewProc("CryptEncodeObject")
	procCertStrToName                     = modcrypt32.NewProc("CertStrToNameW")
	procCertCreateSelfSignCertificate     = modcrypt32.NewProc("CertCreateSelfSignCertificate")
	procCertSetCertificateContextProperty = modcrypt32.NewProc("CertSetCertificateContextProperty")
	procCertAddCertificateContextToStore  = modcrypt32.NewProc("CertAddCertificateContextToStore")
	procCertFreeCertificateContext        = modcrypt32.NewProc("CertFreeCertificateContext")
	procCertAddEncodedCertificateToStore  = modcrypt32.NewProc("CertAddEncodedCertificateToStore")

	procCryptDestroyKey = modadvapi32.NewProc("CryptDestroyKey")
	procCryptGenKey     = modadvapi32.NewProc("CryptGenKey")
)

type SPC_UUID [16]byte

type CRYPT_DATA_BLOB struct {
	CbData DWORD
	PbData uintptr
}

type CERT_NAME_BLOB = CRYPT_DATA_BLOB
type CRYPT_INTEGER_BLOB = CRYPT_DATA_BLOB
type CERT_RDN_VALUE_BLOB = CRYPT_DATA_BLOB

type SPC_SERIALIZED_OBJECT struct {
	ClassId        SPC_UUID
	SerializedData CRYPT_DATA_BLOB
}

type SPC_LINK struct {
	DwLinkChoice DWORD
	//union  LPWSTR(pwszUrl) SPC_SERIALIZED_OBJECT LPWSTR
	Union SPC_SERIALIZED_OBJECT
}

var ()

const (
	X509_CERT                      = 1
	X509_CERT_TO_BE_SIGNED         = 2
	X509_CERT_CRL_TO_BE_SIGNED     = 3
	X509_CERT_REQUEST_TO_BE_SIGNED = 4
	X509_EXTENSIONS                = 5
	X509_NAME_VALUE                = 6
	X509_NAME                      = 7
	X509_PUBLIC_KEY_INFO           = 8

	X509_ENHANCED_KEY_USAGE = 36

	X509_AUTHORITY_KEY_ID      = 9
	X509_KEY_ATTRIBUTES        = 10
	X509_KEY_USAGE_RESTRICTION = 11
	X509_ALTERNATE_NAME        = 12
	X509_BASIC_CONSTRAINTS     = 13
	X509_KEY_USAGE             = 14
	X509_BASIC_CONSTRAINTS2    = 15
	X509_CERT_POLICIES         = 16
)

const (
	SZOID_ENHANCED_KEY_USAGE   = "2.5.29.37"
	SZOID_PKIX_KP_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
	SZOID_SUBJECT_ALT_NAME     = "2.5.29.7"
	SZOID_CERT_POLICIES        = "2.5.29.32"

	SZOID_RSA_SHA1RSA   = "1.2.840.113549.1.1.5"
	SZOID_RSA_SHA256RSA = "1.2.840.113549.1.1.11"

	SZOID_PKIX_POLICY_QUALIFIER_CPS        = "1.3.6.1.5.5.7.2.1"
	SZOID_PKIX_POLICY_QUALIFIER_USERNOTICE = "1.3.6.1.5.5.7.2.2"
)

const (
	CERT_ALT_NAME_URL = 7

	CERT_RDN_IA5_STRING = 7

	CERT_FRIENDLY_NAME_PROP_ID = 11
)

func CryptEncodeObjectRaw(dwCertEncodingType DWORD, lpszStructType uintptr, pvStructInfo unsafe.Pointer) (outEncoded []byte, err error) {
	dwSize, err := CryptEncodeObject(dwCertEncodingType, lpszStructType, uintptr(pvStructInfo), nil)
	if err != nil {
		fmt.Println("$$", dwSize)
		return
	}
	buf := make([]byte, dwSize)
	dwSize2, err := CryptEncodeObject(dwCertEncodingType, lpszStructType, uintptr(pvStructInfo), buf)
	if err != nil {
		return
	}
	if dwSize != dwSize2 {
		fmt.Println("CryptEncodeObjectRaw error")
	}
	outEncoded = buf
	return
}

func CryptEncodeObject(dwCertEncodingType DWORD, lpszStructType uintptr, pvStructInfo uintptr, outEncoded []byte) (size int, e error) {

	size = len(outEncoded)
	ret, _, lastErr := procCryptEncodeObject.Call(
		uintptr(dwCertEncodingType),
		lpszStructType,
		pvStructInfo,
		SpliceToPtr(outEncoded),
		uintptr(unsafe.Pointer(&size)),
	)

	if ret == 0 {
		size = 0
		e = lastErr
	}

	return
}
func CertStrToNameRaw(
	dwCertEncodingType DWORD,
	pszX500 string,
	dwStrType DWORD,
) (pbEncoded []byte, err error) {
	size, err := CertStrToName(dwCertEncodingType, pszX500, dwStrType, 0, nil)
	if err != nil {
		return
	}
	buf := make([]byte, size)
	_, err = CertStrToName(dwCertEncodingType, pszX500, dwStrType, 0, buf)
	if err != nil {
		return
	}
	pbEncoded = buf
	return
}

func CertStrToName(
	dwCertEncodingType DWORD,
	pszX500 string,
	dwStrType DWORD,
	pvReserved uintptr,
	pbEncoded []byte,
) (size int, err error) {

	size = len(pbEncoded)
	ret, _, lastErr := procCertStrToName.Call(
		uintptr(dwCertEncodingType),
		StringToUTF16Ptr(pszX500),
		uintptr(dwStrType),
		pvReserved,
		SpliceToPtr(pbEncoded),
		uintptr(unsafe.Pointer(&size)),
		0,
	)
	if ret != 1 {
		err = lastErr
	}
	return
}

type CERT_ENHKEY_USAGE struct {
	CUsageIdentifier     DWORD
	RgpszUsageIdentifier *uintptr
}

type CTL_USAGE = CERT_ENHKEY_USAGE

type CRYPT_BIT_BLOB struct {
	CbData      DWORD
	PbData      uintptr
	CUnusedBits DWORD
}

type CERT_PUBLIC_KEY_INFO struct {
	Algorithm CRYPT_ALGORITHM_IDENTIFIER
	PublicKey CRYPT_BIT_BLOB
}

type CERT_EXTENSION struct {
	PszObjId  uintptr
	FCritical BOOL
	Value     CRYPT_OBJID_BLOB
}

// certenrolls_begin -- CERT_CONTEXT
type CERT_INFO struct {
	DwVersion            DWORD
	SerialNumber         CRYPT_INTEGER_BLOB
	SignatureAlgorithm   CRYPT_ALGORITHM_IDENTIFIER
	Issuer               CERT_NAME_BLOB
	NotBefore            FILETIME
	NotAfter             FILETIME
	Subject              CERT_NAME_BLOB
	SubjectPublicKeyInfo CERT_PUBLIC_KEY_INFO
	IssuerUniqueId       CRYPT_BIT_BLOB
	SubjectUniqueId      CRYPT_BIT_BLOB
	CExtension           DWORD
	RgExtension          *CERT_EXTENSION
}

type CERT_CONTEXT struct {
	DwCertEncodingType DWORD
	PbCertEncoded      uintptr
	CbCertEncoded      DWORD
	PCertInfo          *CERT_INFO
	HCertStore         HANDLE
}

type CERT_ALT_NAME_ENTRY struct {
	DwAltNameChoice DWORD
	Union           CRYPT_DATA_BLOB
}

type CERT_ALT_NAME_INFO struct {
	CAltEntry  DWORD
	RgAltEntry *CERT_ALT_NAME_ENTRY
}

type CERT_NAME_VALUE struct {
	DwValueType DWORD
	Value       CERT_RDN_VALUE_BLOB
}

type CERT_POLICY_QUALIFIER_INFO struct {
	PszPolicyQualifierId uintptr
	Qualifier            CRYPT_OBJID_BLOB
}

type CERT_POLICY_INFO struct {
	PszPolicyIdentifier uintptr
	CPolicyQualifier    DWORD
	RgPolicyQualifier   *CERT_POLICY_QUALIFIER_INFO
}

type CERT_POLICIES_INFO struct {
	CPolicyInfo  DWORD
	RgPolicyInfo *CERT_POLICY_INFO
}

type CERT_EXTENSIONS_ARRAY struct {
	CExtension  DWORD
	RgExtension *CERT_EXTENSION
}

type CERT_EXTENSIONS = CERT_EXTENSIONS_ARRAY

type CRYPT_KEY_PROV_PARAM struct {
	DwParam DWORD
	PbData  uintptr
	CbData  DWORD
	DwFlags DWORD
}

type CRYPT_KEY_PROV_INFO struct {
	PwszContainerName uintptr
	PwszProvName      uintptr
	DwProvType        DWORD
	DwFlags           DWORD
	CProvParam        DWORD
	RgProvParam       *CRYPT_KEY_PROV_PARAM
	DwKeySpec         DWORD
}

type ALG_ID = uint32

func CryptGenKey(
	hProv HANDLE,
	Algid ALG_ID,
	dwFlags DWORD,
) (hKey HANDLE, err error) {
	var phKey HANDLE
	ret, _, lastErr := procCryptGenKey.Call(uintptr(hProv), uintptr(Algid), uintptr(dwFlags), uintptr(unsafe.Pointer(&phKey)))
	if ret != 1 {
		err = lastErr
	}
	return
}

func CertCreateSelfSignCertificate(
	hCryptProvOrNCryptKey HANDLE,
	pSubjectIssuerBlob *CERT_NAME_BLOB,
	dwFlags DWORD,
	pKeyProvInfo *CRYPT_KEY_PROV_INFO,
	pSignatureAlgorithm *CRYPT_ALGORITHM_IDENTIFIER,
	pStartTime *SYSTEMTIME,
	pEndTime *SYSTEMTIME,
	pExtensions *CERT_EXTENSIONS,
) (ctx *CERT_CONTEXT, err error) {
	ret, _, lastErr := procCertCreateSelfSignCertificate.Call(
		uintptr(hCryptProvOrNCryptKey),
		uintptr(unsafe.Pointer(pSubjectIssuerBlob)),
		uintptr(dwFlags),
		uintptr(unsafe.Pointer(pKeyProvInfo)),
		uintptr(unsafe.Pointer(pSignatureAlgorithm)),
		uintptr(unsafe.Pointer(pStartTime)),
		uintptr(unsafe.Pointer(pEndTime)),
		uintptr(unsafe.Pointer(pExtensions)),
	)
	if ret == 0 {
		err = lastErr
	}
	return (*CERT_CONTEXT)(unsafe.Pointer(ret)), err
}

func CryptDestroyKey(hKey HANDLE) (err error) {
	ret, _, lastErr := procCryptDestroyKey.Call(uintptr(hKey))
	if ret != 1 {
		err = lastErr
	}
	return
}

func CertSetCertificateContextProperty(
	pCertContext *CERT_CONTEXT,
	dwPropId DWORD,
	dwFlags DWORD,
	pvData uintptr,
) (err error) {
	/*
			[in] PCCERT_CONTEXT pCertContext,
		[in] DWORD          dwPropId,
		[in] DWORD          dwFlags,
		[in] const void     *pvData
	*/
	ret, _, lastErr := procCertSetCertificateContextProperty.Call(
		uintptr(unsafe.Pointer(pCertContext)),
		uintptr(dwPropId),
		uintptr(dwFlags),
		pvData,
	)
	if ret != 1 {
		err = lastErr
	}
	return
}

func CertAddCertificateContextToStore(
	hCertStore HANDLE,
	pCertContext *CERT_CONTEXT,
	dwAddDisposition DWORD,
	ppStoreContext **CERT_CONTEXT) (err error) {
	ret, _, lastErr := procCertAddCertificateContextToStore.Call(
		uintptr(hCertStore),
		uintptr(unsafe.Pointer(pCertContext)),
		uintptr(dwAddDisposition),
		uintptr(unsafe.Pointer(ppStoreContext)),
	)
	if ret != 1 {
		err = lastErr
	}
	return
}

func CertFreeCertificateContext(pCertContext *CERT_CONTEXT) (err error) {
	ret, _, lastErr := procCertFreeCertificateContext.Call(
		uintptr(unsafe.Pointer(pCertContext)),
	)
	if ret != 1 {
		err = lastErr
	}
	return
}

func CertAddEncodedCertificateToStore(
	hCertStore HANDLE,
	dwCertEncodingType DWORD,
	pbCertEncoded uintptr,
	cbCertEncoded DWORD,
	dwAddDisposition DWORD,
	ppCertContext **CERT_CONTEXT,
) (err error) {
	ret, _, lastErr := procCertAddEncodedCertificateToStore.Call(
		uintptr(hCertStore),
		uintptr(dwCertEncodingType),
		uintptr(pbCertEncoded),
		uintptr(cbCertEncoded),
		uintptr(dwAddDisposition),
		uintptr(unsafe.Pointer(ppCertContext)),
	)
	if ret != 1 {
		err = lastErr
	}
	return
}
