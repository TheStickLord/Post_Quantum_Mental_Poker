from openfhe import CCParamsBGVRNS, GenCryptoContext, PKESchemeFeature

params = CCParamsBGVRNS()
params.SetPlaintextModulus(65537)
params.SetMultiplicativeDepth(2)

bgv = GenCryptoContext(params)
bgv.Enable(PKESchemeFeature.PKE)