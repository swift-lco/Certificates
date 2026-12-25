import TestFlows

@main
enum CertificatesTestsMain {
    static func main() async {
        await TestFlowCLI.run(CertificatesFlowSuite.suite)
    }
}

enum CertificatesFlowSuite {
    static let suite = TestSuite("certificates", title: "Certificates flow tests", tests: [
        namesFlow,
        requestFlow,
        policyFlow,
        summaryFlow,
        fileFlow,
        watchedFlow,
        expiryFlow,
        servedFlow,
        judgesFlow,
        appleTrustFlow,
    ])
}
