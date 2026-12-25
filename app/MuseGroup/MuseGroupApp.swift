import SwiftUI
import WebKit
import UserNotifications

@main
struct MuseGroupApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                .preferredColorScheme(.dark)
        }
    }
}

enum ServerConfig {
    static var url: URL? {
        guard let s = UserDefaults.standard.string(forKey: "serverURL"),
              let u = URL(string: s), u.host != nil,
              ["http", "https"].contains(u.scheme?.lowercased() ?? "") else { return nil }
        return u
    }
    static func save(_ s: String) { UserDefaults.standard.set(s, forKey: "serverURL") }
    static func clear() { UserDefaults.standard.removeObject(forKey: "serverURL") }
}

struct ServerSetupView: View {
    @State private var text = ""
    @State private var error = ""
    var onSaved: () -> Void
    var body: some View {
        VStack(spacing: 18) {
            Text("AI 统筹").font(.title2.bold()).foregroundColor(.white)
            Text("填你自己的服务器地址 / Enter your server address\n例如 e.g. https://group.example.com:8091/")
                .multilineTextAlignment(.center).foregroundColor(.gray)
            TextField("https://your-domain:8091/", text: $text)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
                .keyboardType(.URL).padding(14)
                .background(Color.white.opacity(0.08)).cornerRadius(12)
                .foregroundColor(.white)
            if !error.isEmpty { Text(error).foregroundColor(.red).font(.footnote) }
            Button("连接 / Connect") {
                var s = text.trimmingCharacters(in: .whitespaces)
                if !s.contains("://") { s = "https://" + s }
                if !s.hasSuffix("/") { s += "/" }
                guard let u = URL(string: s), u.host != nil else { error = "地址不对，检查一下 / Invalid address"; return }
                ServerConfig.save(s); onSaved()
            }
            .padding(.horizontal, 36).padding(.vertical, 12)
            .background(Color(red: 0.03, green: 0.76, blue: 0.39))
            .foregroundColor(.white).cornerRadius(22)
        }.padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(red: 0.051, green: 0.051, blue: 0.051).ignoresSafeArea())
    }
}

struct ContentView: View {
    @State private var configured = ServerConfig.url != nil
    @StateObject private var model = WebModel()

    private static var askedNotifications = false
    init() {
        // Badge (red count on the app icon) needs notification authorization.
        if !Self.askedNotifications {
            Self.askedNotifications = true
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .badge, .sound]) { _, _ in }
        }
    }

    var body: some View {
        ZStack {
            Color(red: 0.051, green: 0.051, blue: 0.051).ignoresSafeArea()
            if configured { WebView(model: model) }
            if configured && !model.pageReady && !model.loadFailed {
                SplashView().transition(.opacity)
            }
            if !configured {
                ServerSetupView { configured = true; model.loadConfigured() }
            }
            if configured && model.loadFailed {
                VStack(spacing: 16) {
                    Image(systemName: "wifi.exclamationmark")
                        .font(.system(size: 44))
                        .foregroundColor(.gray)
                    Text("连不上群聊服务器 / Cannot reach server")
                        .foregroundColor(.white)
                        .font(.headline)
                    Text("检查网络后再试一次 / Check your connection")
                        .foregroundColor(.gray)
                        .font(.subheadline)
                    Button("重新加载 / Reload") { model.reload() }
                        .padding(.horizontal, 28)
                        .padding(.vertical, 10)
                        .background(Color(red: 0.03, green: 0.76, blue: 0.39))
                        .foregroundColor(.white)
                        .cornerRadius(20)
                    Button("更换服务器地址 / Change server") { ServerConfig.clear(); configured = false }
                        .foregroundColor(.gray)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(red: 0.051, green: 0.051, blue: 0.051))
            }
        }
    }
}

final class WebModel: ObservableObject {
    @Published var loadFailed = false
    @Published var pageReady = false
    weak var webView: WKWebView?
    var url: URL { ServerConfig.url ?? URL(string: "about:blank")! }
    // Preload: the web view is created and starts loading in init, before
    // SwiftUI lays out the first frame, so the network round-trip overlaps
    // app launch instead of starting after it.
    let preloaded: WKWebView
    let coordinator: WebView.Coordinator
    init() {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        config.allowsInlineMediaPlayback = true
        coordinator = WebView.Coordinator(model: nil)
        config.userContentController.add(coordinator, name: "badge")
        let wv = WKWebView(frame: .zero, configuration: config)
        wv.navigationDelegate = coordinator
        wv.uiDelegate = coordinator
        wv.isOpaque = true
        let bg = UIColor(red: 0.051, green: 0.051, blue: 0.051, alpha: 1)
        wv.backgroundColor = bg
        wv.scrollView.backgroundColor = bg
        wv.scrollView.contentInsetAdjustmentBehavior = .never
        wv.allowsBackForwardNavigationGestures = false // web UI has its own edge swipe-back; native history gestures could leave the app blank
        preloaded = wv
        coordinator.model = self
        webView = wv
        if ServerConfig.url != nil {
            var req = URLRequest(url: url)
            req.cachePolicy = .useProtocolCachePolicy
            wv.load(req)
        }
    }

    func loadConfigured() {
        loadFailed = false; pageReady = false
        webView?.load(URLRequest(url: url))
    }
    func reload() {
        loadFailed = false
        if let webView, webView.url != nil {
            webView.reload()
        } else {
            webView?.load(URLRequest(url: url))
        }
    }
}

struct WebView: UIViewRepresentable {
    @ObservedObject var model: WebModel

    func makeCoordinator() -> Coordinator { model.coordinator }

    func makeUIView(context: Context) -> WKWebView {
        let webView = model.preloaded
        if webView.scrollView.refreshControl == nil {
            let refresh = UIRefreshControl()
            refresh.tintColor = .gray
            refresh.addTarget(context.coordinator, action: #selector(Coordinator.pullRefresh(_:)), for: .valueChanged)
            webView.scrollView.refreshControl = refresh
        }
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}

    static func dismantleUIView(_ uiView: WKWebView, coordinator: Coordinator) {
        uiView.configuration.userContentController.removeScriptMessageHandler(forName: "badge")
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler, WKDownloadDelegate {
        weak var model: WebModel?
        var downloadDestination: URL?
        init(model: WebModel?) { self.model = model }

        // {count: N} from the web UI on every poll / open / read.
        func userContentController(_ userContentController: WKUserContentController,
                                   didReceive message: WKScriptMessage) {
            guard message.name == "badge" else { return }
            var count = 0
            if let dict = message.body as? [String: Any], let n = dict["count"] as? NSNumber {
                count = n.intValue
            } else if let n = message.body as? NSNumber {
                count = n.intValue
            }
            count = min(999, max(0, count))
            DispatchQueue.main.async {
                if #available(iOS 16.0, *) {
                    UNUserNotificationCenter.current().setBadgeCount(count) { _ in }
                } else {
                    UIApplication.shared.applicationIconBadgeNumber = count
                }
            }
        }

        @objc func pullRefresh(_ sender: UIRefreshControl) {
            model?.webView?.reload()
            // Safety net only; didFinish/didFail end it as soon as loading settles.
            DispatchQueue.main.asyncAfter(deadline: .now() + 8) { sender.endRefreshing() }
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            webView.scrollView.refreshControl?.endRefreshing()
            DispatchQueue.main.async {
                self.model?.loadFailed = false
                withAnimation(.easeOut(duration: 0.25)) { self.model?.pageReady = true }
            }
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            report(error)
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            report(error)
        }

        private func report(_ error: Error) {
            model?.webView?.scrollView.refreshControl?.endRefreshing()
            let code = (error as NSError).code
            if code == NSURLErrorCancelled { return }
            DispatchQueue.main.async { self.model?.loadFailed = true }
        }

        // Keep the app on its own server: external links and window.open
        // go to Safari instead of replacing the chat UI with no way back.
        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let url = navigationAction.request.url else { decisionHandler(.cancel); return }
            let scheme = url.scheme?.lowercased() ?? ""
            if scheme == "about" || scheme == "data" || scheme == "blob" {
                decisionHandler(.allow); return
            }
            let trusted = url.host != nil && url.host == ServerConfig.url?.host
            if trusted && url.path.hasPrefix("/media/") &&
               (url.query?.contains("download=1") ?? false) {
                decisionHandler(.download); return
            }
            if trusted && navigationAction.targetFrame != nil {
                decisionHandler(.allow); return
            }
            if scheme == "http" || scheme == "https" {
                UIApplication.shared.open(url)
            }
            decisionHandler(.cancel)
        }

        func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse,
                     decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
            decisionHandler(navigationResponse.canShowMIMEType ? .allow : .download)
        }

        func webView(_ webView: WKWebView, navigationAction: WKNavigationAction,
                     didBecome download: WKDownload) {
            download.delegate = self
        }

        func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse,
                     didBecome download: WKDownload) {
            download.delegate = self
        }

        // iOS may kill the web content process under memory pressure;
        // reload instead of leaving a blank screen.
        func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
            model?.pageReady = false
            webView.reload()
        }

        @available(iOS 15.0, *)
        func webView(_ webView: WKWebView,
                     requestMediaCapturePermissionFor origin: WKSecurityOrigin,
                     initiatedByFrame frame: WKFrameInfo,
                     type: WKMediaCaptureType,
                     decisionHandler: @escaping (WKPermissionDecision) -> Void) {
            let trusted = origin.host == ServerConfig.url?.host
            decisionHandler(trusted && type == .microphone ? .grant : .deny)
        }

        // JS alert/confirm/prompt so web UI dialogs work inside the app
        func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                     initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
            present(title: nil, message: message, actions: [("好 / OK", .default, { completionHandler() })])
        }

        func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                     initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
            present(title: nil, message: message, actions: [
                ("取消 / Cancel", .cancel, { completionHandler(false) }),
                ("好 / OK", .default, { completionHandler(true) })
            ])
        }

        func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String,
                     defaultText: String?, initiatedByFrame frame: WKFrameInfo,
                     completionHandler: @escaping (String?) -> Void) {
            guard let root = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene }).first?.windows.first?.rootViewController else {
                completionHandler(nil); return
            }
            let alert = UIAlertController(title: nil, message: prompt, preferredStyle: .alert)
            alert.addTextField { $0.text = defaultText }
            alert.addAction(UIAlertAction(title: "取消 / Cancel", style: .cancel) { _ in completionHandler(nil) })
            alert.addAction(UIAlertAction(title: "好 / OK", style: .default) { _ in
                completionHandler(alert.textFields?.first?.text)
            })
            root.present(alert, animated: true)
        }

        func download(_ download: WKDownload, decideDestinationUsing response: URLResponse,
                      suggestedFilename: String,
                      completionHandler: @escaping (URL?) -> Void) {
            let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
            var dest = dir.appendingPathComponent(suggestedFilename)
            var n = 1
            while FileManager.default.fileExists(atPath: dest.path) {
                dest = dir.appendingPathComponent("\(n)-\(suggestedFilename)"); n += 1
            }
            downloadDestination = dest
            completionHandler(dest)
        }

        func downloadDidFinish(_ download: WKDownload) {
            guard let dest = downloadDestination,
                  let root = UIApplication.shared.connectedScenes
                    .compactMap({ $0 as? UIWindowScene }).first?.windows.first?.rootViewController
            else { return }
            let share = UIActivityViewController(activityItems: [dest], applicationActivities: nil)
            share.popoverPresentationController?.sourceView = root.view
            root.present(share, animated: true)
        }

        func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {}

        private func present(title: String?, message: String,
                             actions: [(String, UIAlertAction.Style, () -> Void)]) {
            guard let root = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene }).first?.windows.first?.rootViewController else {
                actions.first?.2(); return
            }
            let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
            for (name, style, handler) in actions {
                alert.addAction(UIAlertAction(title: name, style: style) { _ in handler() })
            }
            root.present(alert, animated: true)
        }
    }
}

// Skeleton matching the web chat list, shown until the page finishes
// loading so opening the app never flashes a black screen.
struct SplashView: View {
    @State private var pulse = false
    var body: some View {
        VStack(spacing: 0) {
            Text("AI 统筹").font(.system(size: 19, weight: .semibold))
                .foregroundColor(.white).padding(.top, 14).padding(.bottom, 12)
            RoundedRectangle(cornerRadius: 12)
                .fill(Color.white.opacity(0.08)).frame(height: 38)
                .overlay(Text("搜索 / Search").foregroundColor(.gray).font(.system(size: 16)))
                .padding(.horizontal, 14)
            ForEach(0..<5, id: \.self) { _ in
                HStack(spacing: 12) {
                    RoundedRectangle(cornerRadius: 14)
                        .fill(Color.white.opacity(0.09)).frame(width: 52, height: 52)
                    VStack(alignment: .leading, spacing: 9) {
                        RoundedRectangle(cornerRadius: 5)
                            .fill(Color.white.opacity(0.09)).frame(width: 90, height: 15)
                        RoundedRectangle(cornerRadius: 5)
                            .fill(Color.white.opacity(0.07)).frame(width: 180, height: 12)
                    }
                    Spacer()
                }.padding(.horizontal, 16).padding(.vertical, 12)
            }
            Spacer()
            Capsule().fill(Color.white.opacity(0.10))
                .frame(width: 250, height: 58).padding(.bottom, 26)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(red: 0.051, green: 0.051, blue: 0.051).ignoresSafeArea())
        .opacity(pulse ? 0.75 : 1)
        .onAppear { withAnimation(.easeInOut(duration: 0.7).repeatForever(autoreverses: true)) { pulse = true } }
    }
}
