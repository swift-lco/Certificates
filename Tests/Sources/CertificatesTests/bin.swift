import TestFlows

@main
enum CertificatesTestsMain {
    static func main() async {
        await TestFlowCLI.run(
            suite: CertificatesFlowSuite.self
        )
    }
}

enum CertificatesFlowSuite: TestFlowRegistry {
    static let title = "Certificates flow tests"

    static let flows: [TestFlow] = [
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
    ]
}
