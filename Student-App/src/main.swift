import Cocoa
import WebKit
import Security
import CryptoKit
import Darwin

private let kServerHost = "10.91.192.250"
private let kServerPort = 8443
private let kHomeURLString = "https://10.91.192.250:8443/course/view.php?id=3"
private let kExpectedCAFingerprint = "82592489dd78a7578fe3c3e7fc0cfa0e966b52a65b7dc6f9ec4b28e69a3115f2"

func loadPinnedCA() -> SecCertificate? {
    guard let url = Bundle.main.url(forResource: "Lab-CA", withExtension: "crt"),
          let pem = try? String(contentsOf: url, encoding: .utf8) else {
        return nil
    }
    let lines = pem
        .components(separatedBy: .newlines)
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty && !$0.hasPrefix("-----") }
    guard let der = Data(base64Encoded: lines.joined()) else {
        return nil
    }
    let digest = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    guard digest == kExpectedCAFingerprint else {
        return nil
    }
    return SecCertificateCreateWithData(nil, der as CFData)
}

func localPrivateIPv4Addresses() -> [String] {
    var result: [String] = []
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
    defer { freeifaddrs(first) }
    var ptr: UnsafeMutablePointer<ifaddrs>? = first
    while let current = ptr {
        let flags = Int32(current.pointee.ifa_flags)
        let isUp = (flags & IFF_UP) != 0
        let isLoopback = (flags & IFF_LOOPBACK) != 0
        if isUp && !isLoopback, let addr = current.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: host)
                if !ip.hasPrefix("169.254.") && !result.contains(ip) {
                    result.append(ip)
                }
            }
        }
        ptr = current.pointee.ifa_next
    }
    return result
}

func escapeHTML(_ s: String) -> String {
    s.replacingOccurrences(of: "&", with: "&amp;")
        .replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;")
}

final class BrowserWindowController: NSWindowController, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate, NSToolbarDelegate {
    let webView: WKWebView
    private let caCert: SecCertificate?
    private let isPopup: Bool
    private let progressIndicator = NSProgressIndicator()
    private var progressObservation: NSKeyValueObservation?
    private var titleObservation: NSKeyValueObservation?
    private var canGoBackObservation: NSKeyValueObservation?
    private var canGoForwardObservation: NSKeyValueObservation?
    private var backButton: NSButton?
    private var forwardButton: NSButton?
    private var popupControllers: [BrowserWindowController] = []
    private var activeDownloads: [ObjectIdentifier: URL] = [:]

    init(configuration: WKWebViewConfiguration, caCert: SecCertificate?, isPopup: Bool = false) {
        self.caCert = caCert
        self.isPopup = isPopup
        self.webView = WKWebView(frame: NSRect(x: 0, y: 0, width: isPopup ? 1040 : 1280, height: isPopup ? 740 : 840), configuration: configuration)
        let style: NSWindow.StyleMask = [.titled, .closable, .miniaturizable, .resizable]
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: isPopup ? 1040 : 1280, height: isPopup ? 740 : 840),
            styleMask: style,
            backing: .buffered,
            defer: false
        )
        window.title = "IIT (BHU) Varanasi — Learning Management System"
        window.minSize = NSSize(width: 800, height: 560)
        window.collectionBehavior = [.fullScreenPrimary]
        super.init(window: window)

        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.allowsBackForwardNavigationGestures = true

        setupUI(window: window)
        setupObservers()
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func setupUI(window: NSWindow) {
        let container = NSView(frame: window.contentLayoutRect)
        container.autoresizingMask = [.width, .height]

        progressIndicator.style = .bar
        progressIndicator.isIndeterminate = false
        progressIndicator.minValue = 0
        progressIndicator.maxValue = 1
        progressIndicator.isHidden = true
        progressIndicator.translatesAutoresizingMaskIntoConstraints = false

        webView.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(webView)
        container.addSubview(progressIndicator)

        NSLayoutConstraint.activate([
            progressIndicator.topAnchor.constraint(equalTo: container.topAnchor),
            progressIndicator.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            progressIndicator.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            progressIndicator.heightAnchor.constraint(equalToConstant: 2),
            webView.topAnchor.constraint(equalTo: container.topAnchor),
            webView.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            webView.bottomAnchor.constraint(equalTo: container.bottomAnchor)
        ])

        window.contentView = container
        let toolbar = NSToolbar(identifier: "LMSToolbar")
        toolbar.delegate = self
        toolbar.displayMode = .iconAndLabel
        toolbar.allowsUserCustomization = false
        window.toolbar = toolbar
        window.center()
    }

    private func setupObservers() {
        progressObservation = webView.observe(\.estimatedProgress, options: .new) { [weak self] view, _ in
            guard let self else { return }
            let p = view.estimatedProgress
            self.progressIndicator.doubleValue = p
            self.progressIndicator.isHidden = (p >= 1.0 || !view.isLoading)
        }
        titleObservation = webView.observe(\.title, options: .new) { [weak self] view, _ in
            if let title = view.title, !title.isEmpty {
                self?.window?.title = title
            }
        }
        canGoBackObservation = webView.observe(\.canGoBack, options: .new) { [weak self] view, _ in
            self?.backButton?.isEnabled = view.canGoBack
        }
        canGoForwardObservation = webView.observe(\.canGoForward, options: .new) { [weak self] view, _ in
            self?.forwardButton?.isEnabled = view.canGoForward
        }
    }

    func loadHome() {
        guard caCert != nil else {
            showStatusPage(
                title: "Certificate Verification Failed",
                heading: "Invalid Bundled CA Certificate",
                message: "The bundled Lab-CA.crt failed SHA-256 fingerprint verification. Reinstall IIT-BHU-LMS from lab IT.",
                showRetry: false
            )
            return
        }
        if let url = URL(string: kHomeURLString) {
            webView.load(URLRequest(url: url))
        }
    }

    @objc func goBack(_ sender: Any?) { webView.goBack() }
    @objc func goForward(_ sender: Any?) { webView.goForward() }
    @objc func reloadPage(_ sender: Any?) {
        if webView.url == nil || webView.url?.scheme == "about" {
            loadHome()
        } else {
            webView.reload()
        }
    }
    @objc func goHome(_ sender: Any?) { loadHome() }

    @objc func resetSession(_ sender: Any?) {
        let store = webView.configuration.websiteDataStore
        let types = WKWebsiteDataStore.allWebsiteDataTypes()
        store.removeData(ofTypes: types, modifiedSince: .distantPast) { [weak self] in
            DispatchQueue.main.async {
                self?.loadHome()
            }
        }
    }

    // MARK: - NSToolbarDelegate

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [
            .init("back"),
            .init("forward"),
            .init("reload"),
            .init("home"),
            .flexibleSpace,
            .init("reset")
        ]
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        toolbarAllowedItemIdentifiers(toolbar)
    }

    func toolbar(_ toolbar: NSToolbar, itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier, willBeInsertedIntoToolbar flag: Bool) -> NSToolbarItem? {
        let item = NSToolbarItem(itemIdentifier: itemIdentifier)
        switch itemIdentifier.rawValue {
        case "back":
            let btn = NSButton(image: NSImage(systemSymbolName: "chevron.left", accessibilityDescription: "Back") ?? NSImage(), target: self, action: #selector(goBack(_:)))
            btn.bezelStyle = .texturedRounded
            btn.isEnabled = webView.canGoBack
            backButton = btn
            item.view = btn
            item.label = "Back"
        case "forward":
            let btn = NSButton(image: NSImage(systemSymbolName: "chevron.right", accessibilityDescription: "Forward") ?? NSImage(), target: self, action: #selector(goForward(_:)))
            btn.bezelStyle = .texturedRounded
            btn.isEnabled = webView.canGoForward
            forwardButton = btn
            item.view = btn
            item.label = "Forward"
        case "reload":
            let btn = NSButton(image: NSImage(systemSymbolName: "arrow.clockwise", accessibilityDescription: "Reload") ?? NSImage(), target: self, action: #selector(reloadPage(_:)))
            btn.bezelStyle = .texturedRounded
            item.view = btn
            item.label = "Reload"
        case "home":
            let btn = NSButton(image: NSImage(systemSymbolName: "house", accessibilityDescription: "Course Home") ?? NSImage(), target: self, action: #selector(goHome(_:)))
            btn.bezelStyle = .texturedRounded
            item.view = btn
            item.label = "Home"
        case "reset":
            let btn = NSButton(title: "End Session", image: NSImage(systemSymbolName: "rectangle.portrait.and.arrow.right", accessibilityDescription: "End Session") ?? NSImage(), target: self, action: #selector(resetSession(_:)))
            btn.bezelStyle = .texturedRounded
            btn.imagePosition = .imageLeading
            item.view = btn
            item.label = "End Session"
            item.toolTip = "Clear cookies and start a fresh student session"
        default:
            return nil
        }
        return item
    }

    // MARK: - WKNavigationDelegate

    func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              challenge.protectionSpace.host == kServerHost,
              let serverTrust = challenge.protectionSpace.serverTrust,
              let caCert else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let policy = SecPolicyCreateSSL(true, kServerHost as CFString)
        SecTrustSetPolicies(serverTrust, policy)
        SecTrustSetAnchorCertificates(serverTrust, [caCert] as CFArray)
        SecTrustSetAnchorCertificatesOnly(serverTrust, true)

        var error: CFError?
        if SecTrustEvaluateWithError(serverTrust, &error) {
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.cancel)
            return
        }
        if navigationAction.shouldPerformDownload {
            decisionHandler(.download)
            return
        }
        let scheme = (url.scheme ?? "").lowercased()
        if scheme == "about" || scheme == "data" || scheme == "blob" {
            decisionHandler(.allow)
            return
        }
        if scheme == "https" && url.host == kServerHost && (url.port ?? kServerPort) == kServerPort {
            decisionHandler(.allow)
            return
        }
        let alert = NSAlert()
        alert.messageText = "External Links Disabled"
        alert.informativeText = "This lab client only connects to the IIT (BHU) LMS server (\(kServerHost):\(kServerPort)).\n\nBlocked URL: \(url.absoluteString)"
        alert.runModal()
        decisionHandler(.cancel)
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse, decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        if let http = navigationResponse.response as? HTTPURLResponse, http.statusCode == 403 {
            decisionHandler(.cancel)
            let ips = localPrivateIPv4Addresses()
            let ipText = ips.isEmpty ? "Unknown" : ips.joined(separator: ", ")
            showStatusPage(
                title: "Lab Access Not Enabled (403)",
                heading: "This Mac Is Not Yet Authorized",
                message: "The LMS server blocked this Mac (HTTP 403). Ask your lab instructor or administrator to add this Mac's IP address using 08-Lab-Access.command on the server.\n\nDetected Mac IPv4: \(ipText)",
                showRetry: true
            )
            return
        }
        if !navigationResponse.canShowMIMEType {
            decisionHandler(.download)
            return
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        handleLoadError(error)
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        handleLoadError(error)
    }

    private func handleLoadError(_ error: Error) {
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
            return
        }
        if nsError.domain == "WebKitErrorDomain" && nsError.code == 102 {
            return
        }
        let ips = localPrivateIPv4Addresses()
        let ipText = ips.isEmpty ? "No active LAN IPv4 detected" : ips.joined(separator: ", ")
        showStatusPage(
            title: "Cannot Connect to IIT (BHU) LMS",
            heading: "Unable to Reach the Lab Server",
            message: "\(error.localizedDescription)\n\nServer: https://\(kServerHost):\(kServerPort)\nThis Mac IPv4: \(ipText)\n\nCheck that you are on the wired lab network and that this Mac's IP has been enabled by the lab administrator.",
            showRetry: true
        )
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        download.delegate = self
    }

    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        download.delegate = self
    }

    // MARK: - WKDownloadDelegate

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedFilename
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        if let window {
            panel.beginSheetModal(for: window) { [weak self] resp in
                if resp == .OK, let dest = panel.url {
                    self?.activeDownloads[ObjectIdentifier(download)] = dest
                    completionHandler(dest)
                } else {
                    completionHandler(nil)
                }
            }
        } else {
            completionHandler(nil)
        }
    }

    func downloadDidFinish(_ download: WKDownload) {
        let key = ObjectIdentifier(download)
        let dest = activeDownloads.removeValue(forKey: key)
        if let dest {
            NSWorkspace.shared.activateFileViewerSelecting([dest])
        }
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        activeDownloads.removeValue(forKey: ObjectIdentifier(download))
        let alert = NSAlert()
        alert.messageText = "Download Failed"
        alert.informativeText = error.localizedDescription
        if let window { alert.beginSheetModal(for: window) } else { alert.runModal() }
    }

    // MARK: - WKUIDelegate

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        let child = BrowserWindowController(configuration: configuration, caCert: caCert, isPopup: true)
        popupControllers.append(child)
        child.showWindow(nil)
        if let url = navigationAction.request.url, url.host == kServerHost {
            child.webView.load(navigationAction.request)
        }
        return child.webView
    }

    func webViewDidClose(_ webView: WKWebView) {
        if isPopup {
            window?.close()
        }
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = "IIT (BHU) LMS"
        alert.informativeText = message
        if let window {
            alert.beginSheetModal(for: window) { _ in completionHandler() }
        } else {
            alert.runModal()
            completionHandler()
        }
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = "Confirm"
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        if let window {
            alert.beginSheetModal(for: window) { resp in
                completionHandler(resp == .alertFirstButtonReturn)
            }
        } else {
            completionHandler(alert.runModal() == .alertFirstButtonReturn)
        }
    }

    func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String, defaultText: String?, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (String?) -> Void) {
        let alert = NSAlert()
        alert.messageText = prompt
        let input = NSTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 24))
        input.stringValue = defaultText ?? ""
        alert.accessoryView = input
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        if let window {
            alert.beginSheetModal(for: window) { resp in
                completionHandler(resp == .alertFirstButtonReturn ? input.stringValue : nil)
            }
        } else {
            completionHandler(alert.runModal() == .alertFirstButtonReturn ? input.stringValue : nil)
        }
    }

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        if let window {
            panel.beginSheetModal(for: window) { resp in
                completionHandler(resp == .OK ? panel.urls : nil)
            }
        } else {
            completionHandler(panel.runModal() == .OK ? panel.urls : nil)
        }
    }

    private func showStatusPage(title: String, heading: String, message: String, showRetry: Bool) {
        let retryBlock = showRetry
            ? "<button onclick=\"window.location.href='\(kHomeURLString)'\">Retry Connection</button>"
            : ""
        let html = """
        <!doctype html>
        <html>
        <head>
        <meta charset="utf-8">
        <title>\(escapeHTML(title))</title>
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #f3f6fa; color: #162436; margin: 0; display: flex; align-items: center; justify-content: center; min-height: 100vh; }
          .card { background: #fff; border-radius: 14px; box-shadow: 0 10px 30px rgba(15, 35, 65, 0.10); max-width: 560px; padding: 32px; border-top: 6px solid #0f3a5d; }
          h1 { margin: 0 0 12px; font-size: 22px; color: #0f3a5d; }
          p { white-space: pre-wrap; line-height: 1.55; font-size: 14px; color: #2f3e4e; }
          button { margin-top: 16px; background: #0f3a5d; color: #fff; border: 0; border-radius: 8px; padding: 10px 18px; font-size: 14px; font-weight: 600; cursor: pointer; }
          button:hover { background: #175282; }
        </style>
        </head>
        <body>
          <div class="card">
            <h1>\(escapeHTML(heading))</h1>
            <p>\(escapeHTML(message))</p>
            \(retryBlock)
          </div>
        </body>
        </html>
        """
        webView.loadHTMLString(html, baseURL: nil)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var mainController: BrowserWindowController?
    private let caCert = loadPinnedCA()

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMenus()
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = true
        config.preferences.isElementFullscreenEnabled = true
        config.mediaTypesRequiringUserActionForPlayback = []

        let controller = BrowserWindowController(configuration: config, caCert: caCert)
        self.mainController = controller
        controller.showWindow(nil)
        controller.loadHome()
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    @objc func installSystemCA(_ sender: Any?) {
        guard let certURL = Bundle.main.url(forResource: "Lab-CA", withExtension: "crt"),
              caCert != nil else {
            let alert = NSAlert()
            alert.messageText = "Certificate Error"
            alert.informativeText = "Bundled Lab-CA.crt could not be verified."
            alert.runModal()
            return
        }
        let escapedPath = certURL.path.replacingOccurrences(of: "'", with: "'\\''")
        let cmd = "/usr/bin/security add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain '\(escapedPath)'"
        let script = "do shell script \"\(cmd.replacingOccurrences(of: "\"", with: "\\\""))\" with administrator privileges"
        if let appleScript = NSAppleScript(source: script) {
            var errorInfo: NSDictionary?
            appleScript.executeAndReturnError(&errorInfo)
            let alert = NSAlert()
            if let errorInfo {
                alert.messageText = "System Trust Not Installed"
                alert.informativeText = (errorInfo[NSAppleScript.errorMessage] as? String) ?? "Cancelled."
            } else {
                alert.messageText = "Lab Certificate Installed"
                alert.informativeText = "IIT BHU Lab Moodle Local CA is now trusted for SSL in the System keychain."
            }
            alert.runModal()
        }
    }

    @objc func showMyIP(_ sender: Any?) {
        let ips = localPrivateIPv4Addresses()
        let alert = NSAlert()
        alert.messageText = "This Mac's Lab IP & Server Info"
        alert.informativeText = "Local IPv4: \(ips.isEmpty ? "None detected" : ips.joined(separator: ", "))\nServer: https://\(kServerHost):\(kServerPort)"
        alert.runModal()
    }

    private func setupMenus() {
        let mainMenu = NSMenu()
        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "About IIT (BHU) LMS", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "End Session & Clear Cookies", action: #selector(BrowserWindowController.resetSession(_:)), keyEquivalent: "r")
        appMenu.addItem(withTitle: "Show This Mac's IP...", action: #selector(showMyIP(_:)), keyEquivalent: "i")
        appMenu.addItem(withTitle: "Install Lab CA into System Keychain...", action: #selector(installSystemCA(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Quit IIT (BHU) LMS", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        let editItem = NSMenuItem()
        mainMenu.addItem(editItem)
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu

        let viewItem = NSMenuItem()
        mainMenu.addItem(viewItem)
        let viewMenu = NSMenu(title: "View")
        viewMenu.addItem(withTitle: "Back", action: #selector(BrowserWindowController.goBack(_:)), keyEquivalent: "[")
        viewMenu.addItem(withTitle: "Forward", action: #selector(BrowserWindowController.goForward(_:)), keyEquivalent: "]")
        viewMenu.addItem(withTitle: "Reload", action: #selector(BrowserWindowController.reloadPage(_:)), keyEquivalent: "r")
        viewMenu.addItem(withTitle: "Course Home", action: #selector(BrowserWindowController.goHome(_:)), keyEquivalent: "h")
        viewItem.submenu = viewMenu

        NSApp.mainMenu = mainMenu
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
