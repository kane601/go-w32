package w32

import (
	"syscall"
	"unsafe"
)

var (
	modwintrust = syscall.NewLazyDLL("wintrust.dll")

	procCryptCATClose                       = modwintrust.NewProc("CryptCATClose")
	procCryptCATOpen                        = modwintrust.NewProc("CryptCATOpen")
	procCryptCATPutMemberInfo               = modwintrust.NewProc("CryptCATPutMemberInfo")
	procCryptCATAdminCalcHashFromFileHandle = modwintrust.NewProc("CryptCATAdminCalcHashFromFileHandle")
	procCryptCATPutAttrInfo                 = modwintrust.NewProc("CryptCATPutAttrInfo")
	procCryptCATPutCatAttrInfo              = modwintrust.NewProc("CryptCATPutCatAttrInfo")
	procCryptCATPersistStore                = modwintrust.NewProc("CryptCATPersistStore")
)

func CryptCATClose(hCatalog HANDLE) bool {
	ret, _, _ := procCryptCATClose.Call(
		uintptr(hCatalog),
	)
	return ret == 1
}

func CryptCATOpen(pwszFileName string, fdwOpenFlags DWORD, hProv HANDLE, dwPublicVersion, dwEncodingType DWORD) HANDLE {
	ret, _, _ := procCryptCATOpen.Call(
		StringToUTF16Ptr(pwszFileName),
		uintptr(fdwOpenFlags),
		uintptr(hProv),
		uintptr(dwPublicVersion),
		uintptr(dwEncodingType),
	)
	if ret == INVALID_HANDLE_VALUE {
		return 0
	}
	return HANDLE(ret)
}

type CRYPT_OBJID_BLOB = CRYPT_DATA_BLOB
type CRYPT_ATTR_BLOB = CRYPT_DATA_BLOB
type CRYPT_HASH_BLOB = CRYPT_DATA_BLOB

type CRYPT_ATTRIBUTE_TYPE_VALUE_REDEF struct {
	PszObjId uintptr
	Value    CRYPT_OBJID_BLOB
}

type CRYPT_ALGORITHM_IDENTIFIER struct {
	PszObjId   uintptr
	Parameters CRYPT_OBJID_BLOB
}

type SIP_INDIRECT_DATA struct {
	Data            CRYPT_ATTRIBUTE_TYPE_VALUE_REDEF
	DigestAlgorithm CRYPT_ALGORITHM_IDENTIFIER
	Digest          CRYPT_HASH_BLOB
}

type CRYPTCATMEMBER struct {
	CbStruct             DWORD
	PwszReferenceTag     uintptr
	PwszFileName         uintptr
	GSubjectType         GUID
	FdwMemberFlags       DWORD
	PIndirectData        *SIP_INDIRECT_DATA
	DwCertVersion        DWORD
	DwReserved           DWORD
	HReserved            HANDLE
	SEncodedIndirectData CRYPT_ATTR_BLOB
	SEncodedMemberInfo   CRYPT_ATTR_BLOB
}

func CryptCATPutMemberInfo(
	hCatalog HANDLE,
	pwszFileName string,
	pwszReferenceTag string,
	pgSubjectType *GUID,
	dwCertVersion DWORD,
	cbSIPIndirectData DWORD,
	pbSIPIndirectData uintptr,
) *CRYPTCATMEMBER {
	ret, _, _ := procCryptCATPutMemberInfo.Call(
		uintptr(hCatalog),
		uintptr(StringToUTF16Ptr(pwszFileName)),
		uintptr(StringToUTF16Ptr(pwszReferenceTag)),
		uintptr(unsafe.Pointer(pgSubjectType)),
		uintptr(dwCertVersion),
		uintptr(cbSIPIndirectData),
		pbSIPIndirectData,
	)
	return (*CRYPTCATMEMBER)(unsafe.Pointer(ret))
}

type CRYPTCATATTRIBUTE struct {
	CbStruct            DWORD
	PwszReferenceTag    uintptr
	DwAttrTypeAndAction DWORD
	CbValue             DWORD
	PbValue             uintptr
	DwReserved          DWORD
}

func CryptCATPutAttrInfo(
	hCatalog HANDLE,
	pCatMember *CRYPTCATMEMBER,
	pwszReferenceTag string,
	dwAttrTypeAndAction DWORD,
	cbData DWORD,
	pbData uintptr,
) *CRYPTCATATTRIBUTE {
	ret, _, _ := procCryptCATPutAttrInfo.Call(
		uintptr(hCatalog),
		uintptr(unsafe.Pointer(pCatMember)),
		uintptr(StringToUTF16Ptr(pwszReferenceTag)),
		uintptr(dwAttrTypeAndAction),
		uintptr(cbData),
		pbData,
	)
	return (*CRYPTCATATTRIBUTE)(unsafe.Pointer(ret))
}

func CryptCATPutCatAttrInfo(
	hCatalog HANDLE,
	pwszReferenceTag string,
	dwAttrTypeAndAction DWORD,
	cbData DWORD,
	pbData uintptr,
) *CRYPTCATATTRIBUTE {
	ret, _, _ := procCryptCATPutCatAttrInfo.Call(
		uintptr(hCatalog),
		uintptr(StringToUTF16Ptr(pwszReferenceTag)),
		uintptr(dwAttrTypeAndAction),
		uintptr(cbData),
		pbData,
	)
	return (*CRYPTCATATTRIBUTE)(unsafe.Pointer(ret))
}

func CryptCATPersistStore(hCatalog HANDLE) bool {
	ret, _, _ := procCryptCATPersistStore.Call(
		uintptr(hCatalog),
	)
	return ret == 1
}

func CryptCATAdminCalcHashFromFileHandle(
	hFile HANDLE,
	pchHash []byte,
	dwFlags DWORD,
) (size int, b bool) {
	size = len(pchHash)
	ret, _, _ := procCryptCATAdminCalcHashFromFileHandle.Call(
		uintptr(hFile),
		uintptr(unsafe.Pointer(&size)),
		SpliceToPtr(pchHash),
		uintptr(dwFlags),
	)
	return size, ret == 1
}
