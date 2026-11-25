package com.flarefitness.monitor.controller;

import com.flarefitness.monitor.FlareSecurityApp;
import com.flarefitness.monitor.api.SiemApiClient;
import com.flarefitness.monitor.model.SiemModels;
import com.flarefitness.monitor.ui.OverviewPane;
import com.flarefitness.monitor.ui.EvidenceBrowserPane;
import com.flarefitness.monitor.ui.InvestigationTimelinePane;
import com.flarefitness.monitor.ui.IncidentPresentation;
import com.flarefitness.monitor.ui.SocFormat;
import javafx.stage.Stage;
import javafx.scene.Scene;
import javafx.scene.input.KeyCode;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.Set;
import java.util.HashMap;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.fxml.FXML;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.control.TitledPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

public class DashboardController {
    @FXML private VBox contentHost;
    @FXML private Label pageTitle;
    @FXML private Label userLabel;
    @FXML private Label connectionLabel;
    @FXML private Label refreshedLabel;
    private SiemApiClient api;
    private SiemModels.User signedInUser;
    private ScheduledExecutorService refreshExecutor;
    private com.flarefitness.monitor.state.SingleFlightRefreshLoop refreshLoop;
    private com.flarefitness.monitor.api.SocInvalidationClient invalidations;
    private CompletableFuture<?> viewRequest,queueEnrichmentRequest,diagnosticsRequest;
    private final List<AutoCloseable> detailV2Components=new ArrayList<>();
    private com.flarefitness.monitor.ui.RuleWorkbenchPane ruleWorkbench;
    private String preferredResponseAccountId;
    private boolean signingOut;
    private String currentView = "overview";
    private long settingsGeneration;
    private CompletableFuture<?> settingsRequest;
    private final Map<String, String> pendingRevocationIds = new HashMap<>();

    private OverviewPane overviewPane;
    private javafx.scene.control.Dialog<Void> automationDialog;
    private CompletableFuture<?> overviewRequest;
    private long overviewGeneration;
    private LocalDateTime overviewFrom;
    private LocalDateTime overviewTo;

    private TextField incidentSearch;
    private ComboBox<FilterOption> severityFilter;
    private ComboBox<FilterOption> statusFilter;
    private ComboBox<FilterOption> classificationFilter;
    private ComboBox<FilterOption> sortFilter;
    private ComboBox<FilterOption> originFilter;
    private CheckBox mineFilter;
    private TableView<SiemModels.Incident> incidentTable;
    private VBox incidentDetail;
    private Stage incidentStage;
    private String openIncidentId;
    private long detailGeneration;
    private InvestigationTimelinePane detailTimeline;
    private TextArea draftNote;
    private TextArea responseReason;
    private Label draftError;
    private boolean noteSaving;
    private EvidenceBrowserPane detailEvidence;
    private EvidenceBrowserPane searchEvidence;
    private Label incidentError;
    private Label pageLabel;
    private Button previousPage;
    private Button nextPage;
    private final Map<String,SiemModels.InvestigationQueueEntry> queueSummaries=new HashMap<>();
    private int blockPage;
    private int historyPage,accountBlockPage;
    private String historyQuery="",accountBlockQuery="",accountBlockStatus="APPLIED";
    private int incidentPage;
    private int incidentTotalPages;
    private String incidentScope = "OPEN";
    private LocalDateTime incidentFrom;
    private LocalDateTime incidentTo;
    private CompletableFuture<?> incidentRequest;
    private long incidentGeneration;
    private boolean configuringFilters;
    private long headerGeneration;
    private CompletableFuture<?> headerRequest;

    public void initializeSession(SiemApiClient api, SiemModels.User user) {
        this.api = api;
        this.signedInUser = user;
        api.operator(user.id());
        userLabel.setText(user.hoTen() + "  ·  " + user.role());
        api.setOnSessionExpired(() -> Platform.runLater(() -> {
            if(signingOut)return;dispose();
            try {FlareSecurityApp.showLogin();}catch(Exception e){throw new IllegalStateException(e);}
        }));
        showOverview();
        refreshHeaderHealth();
        refreshLoop=new com.flarefitness.monitor.state.SingleFlightRefreshLoop(30000,this::refreshWave);refreshLoop.start();
        invalidations=new com.flarefitness.monitor.api.SocInvalidationClient(api,this::reconcileInvalidation);

    }

    @FXML private void showOverview() {
        currentView = "overview";
        pageTitle.setText("Security overview");
        cancelIncidentRequest();
        overviewPane = new OverviewPane(this::openChartFilter, this::refreshOverview);
        ScrollPane scroll = new ScrollPane(overviewPane);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("overview-scroll");
        setContent(scroll);
        refreshOverview();
    }

    @FXML private void showAlerts() {
        openIncidentQueue(null, null, null, null, null);
    }

    @FXML private void showIpIntelligence() {
        currentView = "ip-intelligence";
        pageTitle.setText("IP intelligence");
        cancelDashboardRequests();
        VBox panel = new VBox(12);
        panel.getStyleClass().add("panel");
        TextField ip = new TextField();
        ip.setPromptText("Public IPv4 or IPv6 address");
        Label feedback = stateLabel("Provider lookups run in the background; no key is stored in JavaFX.", "muted");
        TableView<SiemModels.IpIntelligence> table = new TableView<>();
        table.setPrefHeight(310);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.getColumns().add(column("Provider", 140, SiemModels.IpIntelligence::provider));
        table.getColumns().add(column("Status", 140, SiemModels.IpIntelligence::status));
        table.getColumns().add(column("Data", 100, SiemModels.IpIntelligence::dataProvenance));
        table.getColumns().add(column("Country", 90, value -> safe(value.countryCode())));
        table.getColumns().add(column("ASN", 110, value -> safe(value.asn())));
        table.getColumns().add(column("Organization", 220, value -> safe(value.asName())));
        table.getColumns().add(column("Anonymous", 110,
                value -> value.anonymousFlag() == null ? "Unavailable" : value.anonymousFlag() ? "Yes" : "No"));
        table.getColumns().add(column("Hosting", 90,
                value -> value.hostingFlag() == null ? "Unavailable" : value.hostingFlag() ? "Yes" : "No"));
        table.getColumns().add(column("Abuse score", 110,
                value -> value.abuseScore() == null ? "Unavailable" : value.abuseScore().toString()));
        table.getColumns().add(column("Reports", 90,
                value -> value.totalReports() == null ? "—" : value.totalReports().toString()));
        table.getColumns().add(column("Observed", 150, value -> safeTime(value.observedAt())));
        Button inspect = secondaryButton("Inspect cached result", () -> {
            if (ip.getText().isBlank()) { feedback.setText("Enter an IP address."); return; }
            api.ipIntelligence(ip.getText().trim())
                    .whenComplete((items, failure) -> Platform.runLater(() -> {
                        if (failure != null) feedback.setText(message(failure));
                        else {
                            table.getItems().setAll(items);
                            feedback.setText(items.isEmpty() ? "No result cached yet." :
                                    "Read provider timestamps before making a decision.");
                        }
                    }));
        });
        Button lookup = actionButton("Request lookup", () -> {
            if (ip.getText().isBlank()) { feedback.setText("Enter an IP address."); return; }
            api.requestIpLookup(ip.getText().trim(), "SOC_REQUEST")
                    .whenComplete((item, failure) -> Platform.runLater(() -> {
                        feedback.setText(failure == null ? "Lookup queued. Refresh the cached result shortly."
                                : message(failure));
                    }));
        });
        Button demo = secondaryButton(isAdminUser() ? "Seed labelled demo" : "View labelled demo", () -> {
            var result = isAdminUser() ? api.seedDemoIpIntelligence() : api.demoIpIntelligence();
            result.whenComplete((items, failure) -> Platform.runLater(() -> {
                if (failure != null) feedback.setText(message(failure));
                else {
                    table.getItems().setAll(items);
                    feedback.setText("DEMO_ONLY: TEST-NET fixture, not a real IPinfo/AbuseIPDB lookup.");
                }
            }));
        });
        api.preventionStatus().whenComplete((status, failure) -> Platform.runLater(() -> {
            if (!"ip-intelligence".equals(currentView)) return;
            if (failure == null) feedback.setText(
                    "IPinfo " + status.ipinfoState() + " · AbuseIPDB " + status.abuseIpDbState()
                            + " · missing fields mean unavailable, never safe.");
        }));
        HBox form = new HBox(8, ip, inspect, lookup, demo);
        HBox.setHgrow(ip, Priority.ALWAYS);
        panel.getChildren().addAll(form, feedback, table);
        setContent(panel);
    }

    @FXML private void showIpBlocks() {
        if(!"ip-blocks".equals(currentView))blockPage=0;
        currentView="ip-blocks";pageTitle.setText("Block IP");cancelDashboardRequests();
        setContent(stateLabel("Loading blocks, ledger and policy ACK…","muted"));
        long generation=settingsGeneration;
        viewRequest=api.blocksWithLedger(blockPage).whenComplete((data,failure)->Platform.runLater(()->{
            if(!"ip-blocks".equals(currentView)||signingOut||generation!=settingsGeneration)return;
            if(failure!=null){showError(failure);return;}
            VBox pane=new VBox(10,stateLabel("Chặn IP thủ công · Gateway "+SocFormat.label(data.policy().gatewayState())+" · published "+data.policy().publishedVersion()+" / ACK "+data.policy().appliedVersion(),"detail-meta"),
                ipBlocksPanel(data.blocks().content(),data));
            VBox.setVgrow(pane.getChildren().getLast(),Priority.ALWAYS);
            Button previous=secondaryButton("← Previous",()->{if(blockPage>0){blockPage--;showIpBlocks();}});
            Button next=secondaryButton("Next →",()->{if(data.blocks().hasNext()){blockPage++;showIpBlocks();}});
            previous.setDisable(data.blocks().page()==0);next.setDisable(!data.blocks().hasNext());
            HBox controls = new HBox(8, previous, stateLabel("Page " + (data.blocks().page()+1)
                    + " / " + Math.max(1, data.blocks().totalPages()) + " · " + data.blocks().totalElements()
                    + " blocks", "muted"), next);
            if (canRespond()) controls.getChildren().add(secondaryButton("Phản ứng tự động", this::showAutomation));
            pane.getChildren().add(controls);
            setContent(pane);markRefreshed();
        }));
    }

    private void showAutomation() {
        if (signingOut || automationDialog != null) return;
        var pane = new com.flarefitness.monitor.ui.AutomationPane(api);
        var scroll = new ScrollPane(pane);
        scroll.setFitToWidth(true);
        scroll.setPrefViewportWidth(1000);
        scroll.setPrefViewportHeight(540);
        var dialog = new javafx.scene.control.Dialog<Void>();
        dialog.initOwner(contentHost.getScene().getWindow());
        dialog.setTitle("Điều khiển phản ứng tự động");
        dialog.setResizable(true);
        dialog.getDialogPane().getStylesheets().addAll(contentHost.getScene().getStylesheets());
        dialog.getDialogPane().getStyleClass().add("root");
        dialog.getDialogPane().setContent(scroll);
        dialog.getDialogPane().getButtonTypes().add(ButtonType.CLOSE);
        dialog.setOnHidden(e -> {
            pane.close();
            automationDialog = null;
        });
        automationDialog = dialog;
        dialog.show();
    }

    private Node ipBlocksPanel(List<SiemModels.IpBlock> items,SiemModels.BlockWorkspace workspace) {
        VBox panel = new VBox(12);
        panel.getStyleClass().add("panel");
        TableView<SiemModels.IpBlock> table = new TableView<>();
        table.setMinHeight(180);
        table.getStyleClass().add("soc-cell-grid");
        VBox.setVgrow(table,Priority.ALWAYS);
        table.setFixedCellSize(70);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.getColumns().add(column("IP", 160, SiemModels.IpBlock::ipAddress));
        table.getColumns().add(column("Tài khoản",220,item->{var context=workspace.accountContexts()==null?null:workspace.accountContexts().get(item.id());
            if(context==null)return "Chưa xác định";
            if(context.accounts()!=null&&!context.accounts().isEmpty())return "Đã đăng nhập: "+IncidentPresentation.accountContext(context);
            return "GUEST".equals(context.sourceStatus())?"Chưa đăng nhập":"Chưa xác định";
        }));
        table.getColumns().add(column("Nguồn", 140, item->SocFormat.label(item.sourceType())));
        table.getColumns().add(column("Reason", 340, SiemModels.IpBlock::reason));
        table.getColumns().add(column("Hết hạn · UTC+7", 190, value -> value.expiresAt()==null?"Đến khi gỡ":safeTime(value.expiresAt())));
        table.getColumns().add(column("Đã gỡ · UTC+7", 190, value -> safeTime(value.revokedAt())));
        table.getColumns().add(column("Gateway ACK",140,value->{
            var ledger=workspace.ledger().stream().filter(row->value.id().equals(row.get("block_id"))).findFirst().orElse(Map.of());
            Object version=ledger.get(value.revokedAt()==null?"published_policy_version":"revoke_policy_version");
            boolean applied=version instanceof Number number && workspace.policy().appliedVersion()!=null && workspace.policy().appliedVersion()>=number.longValue();
            if(value.revokedAt()!=null)return SocFormat.label(applied?"RELEASED":"PENDING_RELEASE");
            if(value.expiresAt()!=null&&!value.expiresAt().isAfter(LocalDateTime.now(ZoneOffset.UTC)))return SocFormat.label("EXPIRED");
            return SocFormat.label(applied?"APPLIED":"PENDING");
        }));
        table.getColumns().get(0).setMinWidth(140);
        table.getColumns().get(1).setMinWidth(170);
        table.getItems().setAll(items);
        Label feedback = stateLabel("Temporary blocks expire. UNTIL_REVOKED requires SOC/Admin release. Pending policy is not applied.", "muted");
        panel.getChildren().addAll(table, feedback);
        if (canRespond()) {
            TextField ip = new TextField();
            ip.setPromptText("Public IP");
            TextField reason = new TextField();
            reason.setPromptText("Specific reason (10+ characters)");
            ComboBox<Integer> duration = filterBox(15, 60, 1440);
            Button block = actionButton("Block with expiry", () -> {
                if (ip.getText().isBlank() || reason.getText().trim().length() < 10) {
                    feedback.setText("Enter a public IP and a reason of at least 10 characters.");
                    return;
                }
                Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION,
                        "Block " + ip.getText().trim() + " for " + duration.getValue()
                                + " minutes? Shared or mobile IPs may represent other users.",
                        ButtonType.CANCEL, ButtonType.OK);
                confirmation.setTitle("Confirm timed IP block");
                confirmation.setHeaderText("SOC response");
                if (confirmation.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
                api.createIpBlock(ip.getText().trim(), reason.getText().trim(),
                                duration.getValue(), null)
                        .whenComplete((value, failure) -> Platform.runLater(() -> {
                            if (failure != null) feedback.setText(message(failure)); else showIpBlocks();
                        }));
            });
            Button revoke = secondaryButton("Revoke selected", () -> {
                SiemModels.IpBlock selected = table.getSelectionModel().getSelectedItem();
                if (selected == null) { feedback.setText("Select a block first."); return; }
                TextInputDialog reasonDialog=new TextInputDialog();reasonDialog.setHeaderText("Lý do gỡ block (10–500 ký tự)");
                String releaseReason=reasonDialog.showAndWait().orElse("").trim();if(releaseReason.length()<10||releaseReason.length()>500){feedback.setText("A specific release reason is required.");return;}
                javafx.scene.control.ChoiceDialog<String> outcome=new javafx.scene.control.ChoiceDialog<>("RISK_ACCEPTED",List.of("RISK_ACCEPTED","FALSE_POSITIVE"));
                outcome.setHeaderText("RISK_ACCEPTED giữ strike; FALSE_POSITIVE vô hiệu hóa strike liên quan.");
                outcome.showAndWait().ifPresent(choice->{String key="revoke:"+selected.id()+":"+selected.version()+":"+releaseReason+":"+choice;
                    api.revokeBlock(selected,releaseReason,choice,pendingRevocationIds.computeIfAbsent(key,k->UUID.randomUUID().toString())).whenComplete((value,failure)->Platform.runLater(()->{
                        if(signingOut||!"ip-blocks".equals(currentView))return;
                        if(failure!=null)feedback.setText(message(failure));else{pendingRevocationIds.remove(key);showIpBlocks();}
                    }));
                });
            });
            HBox form = new HBox(8, ip, reason, duration, block, revoke);
            HBox.setHgrow(reason, Priority.ALWAYS);
            panel.getChildren().addFirst(form);
        }
        return panel;
    }

    @FXML private void showLogs() {
        currentView="logs";pageTitle.setText("Incident queue · ELK Discover");cancelDashboardRequests();
        if(searchEvidence!=null)searchEvidence.dispose();
        searchEvidence=new EvidenceBrowserPane(api,null);searchEvidence.onIncident(id->{showAlerts();openIncident(id);});
        VBox pane=new VBox(10,secondaryButton("← Incident queue",this::showAlerts),searchEvidence);VBox.setVgrow(searchEvidence,Priority.ALWAYS);setContent(pane);
    }
    @FXML private void showGeoIntelligence() {
        currentView="geo-intelligence";pageTitle.setText("GeoIP & IP intelligence");cancelDashboardRequests();
        VBox geo=new VBox(8,stateLabel("Loading geographic data from ELK…","muted"));
        VBox intelligence=new VBox(10),reputationRows=new VBox(8);
        TextField ip=new TextField();ip.setPromptText("Public IP");
        Label feedback=stateLabel("Provider reputation is investigation context; private and TEST-NET IPs are excluded.","muted");
        java.util.concurrent.atomic.AtomicLong lookupGeneration=new java.util.concurrent.atomic.AtomicLong();
        ip.textProperty().addListener((o,old,value)->{lookupGeneration.incrementAndGet();reputationRows.getChildren().clear();feedback.setText("Search the public IP to load its cached reputation.");});
        Button lookup=actionButton("Lookup cached intelligence",()->{
            String requestedIp=ip.getText().trim();long generation=lookupGeneration.incrementAndGet();
            feedback.setText("Loading cached reputation for "+requestedIp+"…");
            api.ipIntelligence(requestedIp).whenComplete((items,error)->Platform.runLater(()->{
                if(signingOut || !"geo-intelligence".equals(currentView) || generation!=lookupGeneration.get() || !requestedIp.equals(ip.getText().trim()))return;
                reputationRows.getChildren().clear();
                if(error!=null){feedback.setText(message(error));return;}
                for(var item:items)reputationRows.getChildren().add(stateLabel(item.ipAddress()+" · "+item.provider()+" · "+SocFormat.label(item.status())+" · "+SocFormat.label(item.dataProvenance())
                    +"\nCountry "+safe(item.countryCode())+" · ASN "+safe(item.asn())+" · "+safe(item.asName())
                    +"\nAbuse score "+(item.abuseScore()==null?"unavailable":item.abuseScore())+" · reports "+(item.totalReports()==null?"unavailable":item.totalReports())
                    +"\nAnonymous "+(item.anonymousFlag()==null?"unavailable":item.anonymousFlag())+" · hosting "+(item.hostingFlag()==null?"unavailable":item.hostingFlag())
                    +"\nQuan sát UTC+7 "+safeTime(item.observedAt())+" · hết hạn UTC+7 "+safeTime(item.expiresAt()),"note-card"));
                feedback.setText(items.isEmpty()?"No cached public-IP intelligence for "+requestedIp:items.size()+" provider results for "+requestedIp);
            }));
        });
        Button refresh=secondaryButton("Request provider refresh",()->{
            String requestedIp=ip.getText().trim();long generation=lookupGeneration.incrementAndGet();
            api.requestIpLookup(requestedIp,"SOC_MANUAL_REVIEW").whenComplete((result,error)->Platform.runLater(()->{
                if(signingOut || !"geo-intelligence".equals(currentView) || generation!=lookupGeneration.get() || !requestedIp.equals(ip.getText().trim()))return;
                feedback.setText(error==null?"Lookup request accepted for "+requestedIp+". Load the cache for current provider status.":message(error));
            }));
        });
        Label providerState = stateLabel("Đang kiểm tra IPinfo và AbuseIPDB…", "muted");
        refresh.setDisable(true);
        api.preventionStatus().whenComplete((status, error) -> Platform.runLater(() -> {
            if (!"geo-intelligence".equals(currentView) || signingOut) return;
            if (error != null) {
                providerState.setText("Chưa đọc được trạng thái nhà cung cấp: " + message(error));
                return;
            }
            String ipinfo = status.ipinfoState(), abuse = status.abuseIpDbState();
            providerState.setText("IPinfo: " + providerStateText(ipinfo)
                    + " · AbuseIPDB: " + providerStateText(abuse));
            refresh.setDisable("NOT_CONFIGURED".equals(ipinfo) && "NOT_CONFIGURED".equals(abuse));
        }));
        intelligence.getChildren().addAll(providerState, new javafx.scene.layout.FlowPane(8,8,ip,lookup,refresh),feedback,reputationRows);
        Tab locations=new Tab("GeoIP · ELK",geo),reputation=new Tab("IP intelligence",intelligence);locations.setClosable(false);reputation.setClosable(false);setContent(new TabPane(locations,reputation));
        LocalDateTime to=LocalDateTime.now(ZoneOffset.UTC);viewRequest=api.geoSummary(to.minusHours(24),to).whenComplete((data,error)->Platform.runLater(()->{
            if(!"geo-intelligence".equals(currentView)||signingOut)return;
            if(error!=null){geo.getChildren().setAll(stateLabel(message(error),"error-text"));return;}
            if(!"AVAILABLE".equals(data.sourceStatus())){geo.getChildren().setAll(stateLabel("ELK source: "+data.sourceStatus(),"error-text"));return;}
            if(data.events()==0){geo.getChildren().setAll(stateLabel("Elasticsearch available; no access log in the last 24 hours.","muted"));return;}
            geo.getChildren().setAll(stateLabel(SocFormat.count(data.events())+" log · "+SocFormat.count(data.geolocated())+" đã định vị · "+SocFormat.count(data.publicWithoutGeo())+" log IP công cộng chưa có GeoIP\nPhạm vi IP: "+SocFormat.scopes(data.scopes()),"detail-meta"));
            if(data.publicWithoutGeo()>0)geo.getChildren().add(stateLabel("Some public IPs have no GeoIP result; check City/ASN database health or address coverage.","stale-banner"));
            if(!data.locations().isEmpty()){Node table=geoTable(data.locations());geo.getChildren().add(table);VBox.setVgrow(table,Priority.ALWAYS);}
            else geo.getChildren().add(stateLabel("No location available. Private / loopback / TEST-NET addresses retain their scope labels.","muted"));
        }));
    }


    private String providerStateText(String state) {
        return "NOT_CONFIGURED".equals(state) ? "Chưa cấu hình khóa API" : safe(state);
    }

    @FXML private void showGeo() {
        currentView = "geo";
        pageTitle.setText("GeoIP activity");
        cancelDashboardRequests();
        setContent(stateLabel("Đang tổng hợp vị trí nguồn truy cập…", "muted"));
        LocalDateTime to = LocalDateTime.now(ZoneOffset.UTC);
        viewRequest=api.geo(to.minusHours(24), to).whenComplete((items, failure) -> Platform.runLater(() -> {
            if (!"geo".equals(currentView)) return;
            if (failure != null) showError(failure); else {
                setContent(geoTable(items));
                markRefreshed();
            }
        }));
    }

    @FXML private void showHistory() {
        currentView="history";pageTitle.setText("History");cancelDashboardRequests();long generation=settingsGeneration;
        TextField search=new TextField(historyQuery);search.setPromptText("Tìm IP, rule hoặc tình huống");
        Button find=secondaryButton("Search",()->{historyQuery=search.getText().trim();historyPage=0;showHistory();});search.setOnAction(e->find.fire());
        HBox filters=new HBox(8,search,find);HBox.setHgrow(search,Priority.ALWAYS);
        var table=incidentTable();table.setId("history-incidents");
        table.getColumns().add(column("Kết luận",150,item->"TRUE_POSITIVE".equals(item.conclusion())?"True":"FALSE_POSITIVE".equals(item.conclusion())?"False-positive":"—"));
        table.getColumns().add(column("Hoàn tất · UTC+7",220,item->{var summary=queueSummaries.get(item.id());return summary==null?"Đang tải…":safeTime(summary.closedAt());}));
        Label feedback=stateLabel("Đang tải ca đã xử lý…","muted");HBox pages=new HBox(8);
        VBox root=new VBox(10,filters,feedback,table,pages);VBox.setVgrow(table,Priority.ALWAYS);setContent(root);
        var query=new SiemModels.IncidentQuery(historyPage,50,historyQuery,"CLOSED",null,null,"ALL","COMPLETED",null,null,null,null,false);
        viewRequest=api.incidents(query).whenComplete((page,failure)->Platform.runLater(()->{
            if(signingOut||!"history".equals(currentView)||generation!=settingsGeneration)return;
            if(failure!=null){feedback.setText(message(failure));return;}
            queueSummaries.clear();table.getItems().setAll(page.content());feedback.setText(page.totalElements()+" ca đã xử lý");
            Button previous=secondaryButton("← Previous",()->{if(historyPage>0){historyPage--;showHistory();}}),next=secondaryButton("Next →",()->{historyPage++;showHistory();});
            previous.setDisable(page.page()==0);next.setDisable(!page.hasNext());pages.getChildren().setAll(previous,stateLabel("Page "+(page.page()+1)+" / "+Math.max(1,page.totalPages()),"muted"),next);
            if(!page.content().isEmpty())queueEnrichmentRequest=api.queueSummaries(page.content().stream().map(SiemModels.Incident::id).toList()).whenComplete((summaries,error)->Platform.runLater(()->{
                if(signingOut||!"history".equals(currentView)||generation!=settingsGeneration)return;
                if(error!=null){feedback.setText(message(error));return;}summaries.content().forEach(item->queueSummaries.put(item.incident().id(),item));table.refresh();
            }));markRefreshed();
        }));
    }

    @FXML private void showAccountBlocks() {
        currentView="account-blocks";pageTitle.setText("Block account");cancelDashboardRequests();long generation=settingsGeneration;
        TextField search=new TextField(accountBlockQuery);search.setPromptText("Tìm tài khoản hoặc lý do khóa");
        ComboBox<String> status=filterBox("APPLIED","EXPIRED","RELEASED","ALL");status.setValue(accountBlockStatus);
        status.setConverter(new javafx.util.StringConverter<>(){public String toString(String value){return switch(value){case "APPLIED"->"Đang khóa";case "EXPIRED"->"Hết hạn";case "RELEASED"->"Đã gỡ";default->"Tất cả";};}public String fromString(String value){return value;}});
        Button find=secondaryButton("Search",()->{accountBlockQuery=search.getText().trim();accountBlockStatus=status.getValue();accountBlockPage=0;showAccountBlocks();});search.setOnAction(e->find.fire());status.setOnAction(e->find.fire());
        TableView<SiemModels.AccountBlock> table=new TableView<>();table.setId("account-blocks-table");table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        table.getColumns().add(column("Tài khoản",180,SiemModels.AccountBlock::username));
        table.getColumns().add(column("Trạng thái",130,item->status.getConverter().toString(item.effectiveStatus())));
        table.getColumns().add(column("Lý do",260,item->item.action().reason()));
        table.getColumns().add(column("Người khóa",180,item->safe(item.actorName())));
        table.getColumns().add(column("Khóa lúc · UTC+7",210,item->safeTime(item.action().createdAt())));
        table.getColumns().add(column("Hết hạn · UTC+7",210,item->item.action().expiresAt()==null?"Đến khi gỡ":safeTime(item.action().expiresAt())));
        table.getColumns().add(column("Ca liên quan",300,item->IncidentPresentation.shortId(item.action().incidentId())));
        Label feedback=stateLabel("Đang tải danh sách khóa tài khoản…","muted");
        Button release=actionButton("Gỡ khóa",()->{
            var selected=table.getSelectionModel().getSelectedItem();if(selected==null||!"APPLIED".equals(selected.effectiveStatus())){feedback.setText("Chọn tài khoản đang bị khóa.");return;}
            TextInputDialog reason=new TextInputDialog();reason.setHeaderText("Lý do gỡ khóa "+selected.username()+" (10–2000 ký tự)");String explanation=reason.showAndWait().orElse("").trim();
            if(explanation.length()<10||explanation.length()>2000){feedback.setText("Nhập lý do 10–2000 ký tự.");return;}
            Alert confirm=new Alert(Alert.AlertType.CONFIRMATION,"Gỡ khóa tài khoản "+selected.username()+"? Tài khoản có thể đăng nhập bằng phiên mới.",ButtonType.CANCEL,ButtonType.OK);if(confirm.showAndWait().orElse(ButtonType.CANCEL)!=ButtonType.OK)return;
            String key="release:"+selected.action().id()+":"+selected.action().version()+":"+explanation;String request=pendingRevocationIds.computeIfAbsent(key,k->UUID.randomUUID().toString());
            api.release(selected.action(),explanation,request).whenComplete((result,error)->Platform.runLater(()->{if(signingOut||!"account-blocks".equals(currentView)||generation!=settingsGeneration)return;if(error!=null)feedback.setText(message(error));else{pendingRevocationIds.remove(key);showAccountBlocks();}}));
        });release.setDisable(!canRespond());
        Button incident=secondaryButton("Xem ca",()->{var row=table.getSelectionModel().getSelectedItem();if(row!=null)openIncident(row.action().incidentId());});
        HBox filters=new HBox(8,search,status,find,release,incident);HBox.setHgrow(search,Priority.ALWAYS);HBox pages=new HBox(8);
        VBox root=new VBox(10,filters,feedback,table,pages);VBox.setVgrow(table,Priority.ALWAYS);setContent(root);
        viewRequest=api.accountBlocks(accountBlockPage,accountBlockStatus,accountBlockQuery).whenComplete((page,failure)->Platform.runLater(()->{
            if(signingOut||!"account-blocks".equals(currentView)||generation!=settingsGeneration)return;
            if(failure!=null){feedback.setText(message(failure));return;}table.getItems().setAll(page.content());feedback.setText(page.totalElements()+" bản ghi khóa tài khoản");
            Button previous=secondaryButton("← Previous",()->{if(accountBlockPage>0){accountBlockPage--;showAccountBlocks();}}),next=secondaryButton("Next →",()->{accountBlockPage++;showAccountBlocks();});previous.setDisable(page.page()==0);next.setDisable(!page.hasNext());
            pages.getChildren().setAll(previous,stateLabel("Page "+(page.page()+1)+" / "+Math.max(1,page.totalPages()),"muted"),next);markRefreshed();
        }));
    }

    private VBox authCorrelationPanel() {
        long generation=settingsGeneration;VBox box=new VBox(8,stateLabel("Điều tra đăng nhập và phiên", "section-title"));
        Label state=stateLabel("Đang tải policy…","muted");box.getChildren().add(state);
        api.authCorrelationPolicy().whenComplete((policy,error)->Platform.runLater(()->{
            if(!settingsCurrent(generation))return;
            if(error!=null){state.setText(message(error));return;}
            state.setText(policy.definitionVersion()+" · "+policy.mode()+" · v"+policy.version()+"\nALERT tạo ca điều tra, không tự chặn IP hoặc cô lập.");
            api.authCorrelationHistory().whenComplete((entries,historyError)->Platform.runLater(()->{
                if(!settingsCurrent(generation)||historyError!=null)return;
                VBox audit=new VBox(6,stateLabel("Lịch sử policy · workflow SOC", "muted"));
                entries.stream().limit(5).forEach(entry->audit.getChildren().add(stateLabel(entry.get("created_at")+" · "+entry.get("actor_user_id")+" · "+entry.get("mode")+" · v"+entry.get("resulting_version")+"\n"+entry.get("reason"),"note-card")));
                box.getChildren().add(audit);
            }));
            if(!isAdminUser())return;
            ComboBox<String> mode=filterBox("OFF","OBSERVE","ALERT");mode.setValue(policy.mode());
            TextField reason=new TextField();reason.setPromptText("Lý do thay đổi policy — ít nhất 10 ký tự");
            Button apply=secondaryButton("Lưu mode",()->{
                String explanation=reason.getText().trim();if(explanation.length()<10){state.setText("Lý do phải có ít nhất10 ký tự.");return;}
                String key="auth-policy:"+policy.version()+":"+mode.getValue()+":"+explanation;
                String request=pendingRevocationIds.computeIfAbsent(key,k->UUID.randomUUID().toString());
                api.changeAuthCorrelationPolicy(policy,mode.getValue(),explanation,request).whenComplete((updated,failure)->Platform.runLater(()->{
                    if(!settingsCurrent(generation))return;
                    if(failure!=null)state.setText(message(failure));else{pendingRevocationIds.remove(key);showSettings();}
                }));
            });box.getChildren().addAll(new javafx.scene.layout.FlowPane(8,8,mode,apply),reason);
        }));return box;
    }

    @FXML private void showSettings() {
        currentView = "settings";
        pageTitle.setText("SIEM settings");
        cancelDashboardRequests();
        long generation = settingsGeneration;
        VBox panel = new VBox(14, stateLabel("Đang kiểm tra backend và test windows…", "muted"));
        panel.getStyleClass().add("panel");
        setContent(panel);
        settingsRequest = api.status().thenCombine(api.testWindows(), SettingsData::new)
                .whenComplete((data, failure) -> Platform.runLater(() -> {
                    if (!settingsCurrent(generation)) return;
                    if (failure != null) showError(failure); else {
                        ScrollPane scroll = new ScrollPane(new VBox(14,authCorrelationPanel(),settingsPanel(data)));
                        scroll.setFitToWidth(true);
                        scroll.getStyleClass().add("overview-scroll");
                        setContent(scroll);
                        markRefreshed();
                    }
                }));
    }

    @FXML private void manualRefresh() {
        refreshHeaderHealth();
        if ("settings".equals(currentView)) showSettings();
        else if ("ip-blocks".equals(currentView)) showIpBlocks();
        else if ("account-blocks".equals(currentView)) showAccountBlocks();
        else if ("rules".equals(currentView)) showRules();
        else refreshCurrentView();
    }

    @FXML private void logout() {
        if (signingOut) return;
        signingOut = true;currentView="signed-out";
        ++headerGeneration;if(headerRequest!=null)headerRequest.cancel(true);
        closeIncidentWindow();
        if(incidentTable!=null)incidentTable.getItems().clear();
        contentHost.getChildren().clear();userLabel.setText("");pendingRevocationIds.clear();signedInUser=null;
        if (searchEvidence!=null)searchEvidence.dispose();
        if (refreshExecutor != null) refreshExecutor.shutdownNow();
        if(refreshLoop!=null)refreshLoop.close();
        cancelDashboardRequests();
        api.logout().whenComplete((ignored, failure) -> Platform.runLater(() -> {
            try {
                FlareSecurityApp.showLogin();
            } catch (Exception exception) {
                throw new IllegalStateException(exception);
            }
            if (failure != null) {
                Alert warning = new Alert(Alert.AlertType.WARNING);
                warning.setTitle("Server logout not confirmed");
                warning.setHeaderText("Local session cleared");
                warning.setContentText("The server did not confirm session revocation. "
                        + "Please check the connection before signing in again.");
                warning.show();
            }
        }));
    }

    public void dispose() {
        if(invalidations!=null)invalidations.close();
        signingOut=true;currentView="signed-out";
        ++headerGeneration;if(headerRequest!=null)headerRequest.cancel(true);
        if(contentHost!=null)contentHost.getChildren().clear();
        if(incidentTable!=null)incidentTable.getItems().clear();
        if(refreshExecutor!=null)refreshExecutor.shutdownNow();
        if(refreshLoop!=null)refreshLoop.close();
        cancelDashboardRequests();closeIncidentWindow();
        if(searchEvidence!=null)searchEvidence.dispose();
        if(api!=null)api.clearSession();
        signedInUser=null;pendingRevocationIds.clear();queueSummaries.clear();
    }
    private void closeDetailV2(){for(var component:detailV2Components)try{component.close();}catch(Exception ignored){}detailV2Components.clear();}
    private CompletableFuture<?> pendingWave(){var pending=new ArrayList<CompletableFuture<?>>();for(var task:java.util.Arrays.asList(headerRequest,overviewRequest,incidentRequest,settingsRequest,viewRequest,queueEnrichmentRequest,diagnosticsRequest))if(task!=null&&!task.isDone())pending.add(task);return pending.isEmpty()?CompletableFuture.completedFuture(null):CompletableFuture.allOf(pending.toArray(CompletableFuture[]::new));}
    private CompletableFuture<?> refreshWave(){if(signingOut)return CompletableFuture.completedFuture(null);if("rules".equals(currentView)&&ruleWorkbench!=null)return ruleWorkbench.refresh();var pending=pendingWave();if(!pending.isDone())return pending;refreshCurrentView();return pendingWave();}
    private CompletableFuture<?> reconcileInvalidation(){
        return pendingWave().handle((value,error)->null).thenCompose(ignored->{
            var result=new CompletableFuture<Void>();
            Platform.runLater(()->{
                if(signingOut){result.complete(null);return;}
                if("rules".equals(currentView)&&ruleWorkbench!=null){ruleWorkbench.refresh().whenComplete((value,error)->{if(error==null)result.complete(null);else result.completeExceptionally(error);});return;}
                refreshCurrentView();pendingWave().whenComplete((value,error)->{if(error==null)result.complete(null);else result.completeExceptionally(error);});
            });
            return result;
        });
    }
    @FXML private void showRules(){cancelDashboardRequests();currentView="rules";pageTitle.setText("Rules ELK");ruleWorkbench=new com.flarefitness.monitor.ui.RuleWorkbenchPane(api);setContent(ruleWorkbench);}
    private void closeIncidentWindow() {
        closeDetailV2();preferredResponseAccountId=null;
        ++detailGeneration;
        if(detailEvidence!=null)detailEvidence.dispose();
        if(detailTimeline!=null)detailTimeline.dispose();
        detailTimeline=null;detailEvidence=null;
        if(incidentStage!=null){incidentStage.setOnCloseRequest(null);incidentStage.close();incidentStage.setScene(null);}
        incidentStage=null;incidentDetail=null;openIncidentId=null;draftNote=null;draftError=null;
    }

    private void refreshHeaderHealth() {
        if(signingOut || api==null)return;
        long generation=++headerGeneration;
        if(headerRequest!=null && !headerRequest.isDone())headerRequest.cancel(true);
        headerRequest=api.status().whenComplete((status,error)->Platform.runLater(()->{
            if(signingOut || generation!=headerGeneration)return;
            if(error!=null){connectionLabel.setText("KÊNH SOC GIÁN ĐOẠN");connectionLabel.setTooltip(new javafx.scene.control.Tooltip("Kết nối máy chủ SOC bị gián đoạn. Dữ liệu đang hiển thị có thể đã cũ."));connectionLabel.getStyleClass().setAll("status-pill","status-error");return;}
            boolean available=status.enabled() && status.elasticsearchAvailable();
            connectionLabel.setText(!status.enabled()?"PIPELINE DISABLED":available?"ELASTIC ONLINE":"ELASTIC OFFLINE");
            connectionLabel.getStyleClass().setAll("status-pill",available?"status-ok":"status-error");
            diagnosticsRequest=api.v2Read("/pipeline-health").handle((health,problem)->{Platform.runLater(()->{
                if(signingOut||generation!=headerGeneration||problem!=null)return;
                String state=health.path("state").asText("UNKNOWN");connectionLabel.setText(switch(state){case "READY"->"ELASTIC ONLINE";case "CATCHING_UP"->"ĐANG LẤY BÙ";case "SYNC_STALE"->"ELK SYNC CHẬM";case "ELK_UNREACHABLE"->"ELK OFFLINE";default->state;});
                connectionLabel.getStyleClass().setAll("status-pill",state.equals("READY")?"status-ok":"status-warning");connectionLabel.setTooltip(new javafx.scene.control.Tooltip("Đồng bộ thành công: "+com.flarefitness.monitor.ui.V2PaneSupport.time(health,"last_sync_success")+" UTC+7\nSự kiện chưa xuất: "+health.path("unexported_events").asLong()));
            });return null;});
        }));
    }

    private void refreshCurrentView() {
        if(signingOut)return;
        refreshHeaderHealth();
        switch (currentView) {
            case "overview" -> refreshOverview();
            case "alerts" -> refreshIncidents();
            case "logs" -> { }
            case "geo" -> showGeo();
            case "history" -> showHistory();
            // These views have user-entered form state and an explicit refresh action.
            case "signatures", "ip-intelligence", "ip-blocks", "account-blocks" -> { }
            // Do not discard an Admin's in-progress test-window form.
            // Settings has explicit refresh controls and the top-bar refresh.
            case "settings", "rules" -> { }
            default -> { }
        }
    }

    private void refreshOverview() {
        if (overviewPane == null || !"overview".equals(currentView)) return;
        if (overviewRequest != null && !overviewRequest.isDone()) overviewRequest.cancel(true);
        long generation = ++overviewGeneration;
        LocalDateTime to = LocalDateTime.now(ZoneOffset.UTC);
        LocalDateTime from = to.minusHours(overviewPane.selectedHours());
        overviewPane.setLoading(true);
        overviewRequest = api.dashboardSummary(from, to)
                .thenCombine(api.status(), OverviewData::new)
                .whenComplete((data, failure) -> Platform.runLater(() -> {
                    if (generation != overviewGeneration || !"overview".equals(currentView)) return;
                    overviewPane.setLoading(false);
                    if (failure != null) {
                        overviewPane.showRefreshError(message(failure));
                        connectionLabel.setText("DEGRADED");
                        connectionLabel.getStyleClass().setAll("status-pill", "status-error");
                        return;
                    }
                    overviewFrom = from;
                    overviewTo = to;
                    overviewPane.update(data.summary());
                    api.investigationMetrics(from,to).whenComplete((metrics,error)->Platform.runLater(()->{
                        if(generation!=overviewGeneration||!"overview".equals(currentView)||signingOut)return;
                        if(error==null)overviewPane.updateMetrics(metrics);
                    }));
                    connectionLabel.setText(data.status.elasticsearchAvailable() ? "ELASTIC ONLINE" : "ELASTIC OFFLINE");
                    connectionLabel.getStyleClass().setAll("status-pill",
                            data.status.elasticsearchAvailable() ? "status-ok" : "status-error");
                    markRefreshed();
                }));
    }

    private void openChartFilter(OverviewPane.ChartFilter filter) {
        String status = "status".equals(filter.dimension()) ? filter.value() : null;
        String severity = "severity".equals(filter.dimension()) ? filter.value() : null;
        String classification = "classification".equals(filter.dimension()) ? filter.value() : null;
        openIncidentQueue(status, severity, classification, overviewFrom, overviewTo);
        configuringFilters = true;
        selectFilter(originFilter, "origin".equals(filter.dimension()) ? filter.value() : null);
        configuringFilters = false;
        resetPageAndRefresh();
    }

    private void openIncidentQueue(
            String status,
            String severity,
            String classification,
            LocalDateTime from,
            LocalDateTime to
    ) {
        currentView = "alerts";
        pageTitle.setText("Incident queue");
        cancelOverviewRequest();
        buildIncidentQueue();
        configuringFilters = true;
        incidentFrom = from;
        incidentTo = to;
        incidentScope = from == null ? "OPEN" : "ALL";
        selectFilter(statusFilter, status == null ? (from == null ? "OPEN" : "ALL") : status);
        selectFilter(severityFilter, severity);
        selectFilter(classificationFilter, classification);
        selectFilter(sortFilter, "LATEST");
        selectFilter(originFilter, null);
        mineFilter.setSelected(false);
        configuringFilters = false;
        refreshIncidents();
    }

    private void buildIncidentQueue() {
        incidentPage = 0;
        incidentTotalPages = 0;
        incidentFrom = null;
        incidentTo = null;
        incidentScope = "OPEN";
        incidentSearch = new TextField();
        incidentSearch.setPromptText("Tìm theo ID ca, IP, rule hoặc tình huống");
        incidentSearch.setOnAction(event -> resetPageAndRefresh());
        severityFilter = filterBox(
                new FilterOption("All severities", null), new FilterOption("Urgent", "URGENT"),
                new FilterOption("High", "HIGH"), new FilterOption("Medium", "MEDIUM"),
                new FilterOption("Low", "LOW"));
        statusFilter = filterBox(
                new FilterOption("All open", "OPEN"), new FilterOption("New", "NEW"),
                new FilterOption("In progress", "IN_PROGRESS"), new FilterOption("Closed", "CLOSED"),
                new FilterOption("All statuses", "ALL"));
        classificationFilter = filterBox(
                new FilterOption("All classifications", null),
                new FilterOption("Investigate", "INVESTIGATE"),
                new FilterOption("Potential noise", "POTENTIAL_NOISE"));
        sortFilter = filterBox(new FilterOption("Mới nhất trước", "LATEST"));
        originFilter = filterBox(new FilterOption("All sources", null),
                new FilterOption(IncidentPresentation.sourceName("ELASTIC"), "ELASTIC"),
                new FilterOption(IncidentPresentation.sourceName("PREVENTION"), "PREVENTION"),
                new FilterOption(IncidentPresentation.sourceName("CORRELATION"), "CORRELATION"),
                new FilterOption(IncidentPresentation.sourceName("MANUAL"), "MANUAL"),
                new FilterOption(IncidentPresentation.sourceName("UNKNOWN"), "UNKNOWN"));
        mineFilter = new CheckBox("Assigned to me");
        severityFilter.setOnAction(event -> { if (!configuringFilters) resetPageAndRefresh(); });
        statusFilter.setOnAction(event -> {
            if (!configuringFilters) { updateScopeFromStatus(); resetPageAndRefresh(); }
        });
        classificationFilter.setOnAction(event -> { if (!configuringFilters) resetPageAndRefresh(); });
        sortFilter.setOnAction(event -> { if (!configuringFilters) resetPageAndRefresh(); });
        originFilter.setOnAction(event -> { if (!configuringFilters) resetPageAndRefresh(); });
        mineFilter.setOnAction(event -> { if (!configuringFilters) resetPageAndRefresh(); });

        Button searchButton = secondaryButton("Search", this::resetPageAndRefresh);
        Button clearButton = secondaryButton("Clear filters", this::clearIncidentFilters);
        HBox searchRow = new HBox(8, incidentSearch, searchButton, clearButton);
        HBox.setHgrow(incidentSearch, Priority.ALWAYS);
        javafx.scene.layout.FlowPane filters=new javafx.scene.layout.FlowPane(8,8,new Label("Mức độ"),severityFilter,new Label("Trạng thái"),statusFilter,mineFilter);
        javafx.scene.layout.FlowPane ownershipFilters=new javafx.scene.layout.FlowPane(8,8);
        javafx.scene.layout.FlowPane advanced=new javafx.scene.layout.FlowPane(8,8,new Label("Phân loại"),classificationFilter,new Label("Sắp xếp"),sortFilter,new Label("Nguồn"),originFilter);
        advanced.setVisible(false);advanced.setManaged(false);
        Button more=secondaryButton("Bộ lọc thêm",()->{boolean show=!advanced.isManaged();advanced.setManaged(show);advanced.setVisible(show);});filters.getChildren().add(more);
        incidentError = stateLabel("", "stale-banner");
        incidentError.setVisible(false);
        incidentError.setManaged(false);

        incidentTable = incidentTable();

        previousPage = secondaryButton("← Previous", () -> { if (incidentPage > 0) { incidentPage--; refreshIncidents(); } });
        nextPage = secondaryButton("Next →", () -> {
            if (incidentPage + 1 < incidentTotalPages) { incidentPage++; refreshIncidents(); }
        });
        pageLabel = new Label("Page 1");
        pageLabel.getStyleClass().add("muted");
        HBox pagination = new HBox(9, previousPage, pageLabel, nextPage);
        pagination.setAlignment(Pos.CENTER_RIGHT);

        VBox root = new VBox(10, searchRow, filters, advanced, incidentError, incidentTable, pagination);
        VBox.setVgrow(incidentTable, Priority.ALWAYS);
        setContent(root);
    }

    private void refreshIncidents() {
        if (incidentTable == null || !"alerts".equals(currentView)) return;
        if (incidentRequest != null && !incidentRequest.isDone()) incidentRequest.cancel(true);
        long generation = ++incidentGeneration;
        String statusValue = filterValue(statusFilter);
        String apiStatus = "OPEN".equals(statusValue) || "ALL".equals(statusValue) ? null : statusValue;
        SiemModels.IncidentQuery query = new SiemModels.IncidentQuery(
                incidentPage, 50, incidentSearch.getText(), apiStatus, filterValue(severityFilter),
                filterValue(classificationFilter), incidentScope, filterValue(sortFilter), incidentFrom, incidentTo,
                filterValue(originFilter), null, mineFilter.isSelected());
        incidentRequest = api.incidents(query).whenComplete((page, failure) -> Platform.runLater(() -> {
            if (generation != incidentGeneration || !"alerts".equals(currentView)) return;
            if (failure != null) {
                incidentError.setText("Showing last successful data · " + message(failure));
                incidentError.setVisible(true);
                incidentError.setManaged(true);
                return;
            }
            incidentError.setVisible(false);
            incidentError.setManaged(false);
            var selectedBefore=incidentTable.getSelectionModel().getSelectedItem();
            String selectedId=selectedBefore==null?null:selectedBefore.id();
            queueSummaries.clear();
            incidentTable.getItems().setAll(page.content());
            if(!page.content().isEmpty())queueEnrichmentRequest=api.queueSummaries(page.content().stream().map(SiemModels.Incident::id).toList()).whenComplete((enriched,error)->Platform.runLater(()->{
                if(signingOut||generation!=incidentGeneration||!"alerts".equals(currentView))return;
                if(error==null){enriched.content().forEach(item->queueSummaries.put(item.incident().id(),item));incidentTable.refresh();}
            }));
            if(selectedId!=null)page.content().stream().filter(item->selectedId.equals(item.id())).findFirst().ifPresent(item->incidentTable.getSelectionModel().select(item));
            incidentTotalPages = page.totalPages();
            pageLabel.setText("Page " + (page.page() + 1) + " of " + Math.max(1, page.totalPages())
                    + " · " + page.totalElements() + " incidents");
            previousPage.setDisable(page.page() == 0);
            nextPage.setDisable(!page.hasNext());

            markRefreshed();
        }));
    }

    private void updateScopeFromStatus() {
        String value = filterValue(statusFilter);
        if ("OPEN".equals(value)) {
            incidentScope = "OPEN";
        } else if ("CLOSED".equals(value) || "ALL".equals(value)) {
            incidentScope = "ALL";
        } else {
            incidentScope = incidentFrom != null ? "ALL" : "OPEN";
        }
    }

    private void clearIncidentFilters() {
        configuringFilters = true;
        incidentSearch.clear();
        selectFilter(severityFilter, null);
        selectFilter(statusFilter, "OPEN");
        selectFilter(classificationFilter, null);
        selectFilter(sortFilter, "LATEST");
        selectFilter(originFilter, null);
        mineFilter.setSelected(false);
        incidentScope = "OPEN";
        incidentFrom = null;
        incidentTo = null;
        incidentPage = 0;
        configuringFilters = false;
        refreshIncidents();
    }

    private void resetPageAndRefresh() { incidentPage = 0; refreshIncidents(); }

    private TableView<SiemModels.Incident> incidentTable() {
        TableView<SiemModels.Incident> table = new TableView<>();
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_ALL_COLUMNS);
        table.getStyleClass().add("soc-cell-grid");
        table.getColumns().add(column("ID ca",160,IncidentPresentation::displayCode));
        table.getColumns().add(column("Mức độ",85,item->SocFormat.label(item.severity())));
        table.getColumns().add(column("Tình huống",200,item->{var view=queueSummaries.get(item.id());return view==null?IncidentPresentation.scenario(item):IncidentPresentation.scenario(item,view.observed(),view.sourceStatus());}));
        table.getColumns().add(column("Nguồn",150,item->queueValue(item,"source.ip",item.sourceIp()==null?"Không ghi nhận":item.sourceIp())));
        table.getColumns().add(column("Đích / server",245,item->{var view=queueSummaries.get(item.id());return IncidentPresentation.target(view==null?null:view.targetContext());}));
        table.getColumns().add(column("Tài khoản",200,item->queueValue(item,"user.name",queueValue(item,"user.id",item.targetUserId()==null?IncidentPresentation.accountContext(queueSummaries.get(item.id())==null?null:queueSummaries.get(item.id()).accountContext()):item.targetUserId()))));
        table.getColumns().add(column("Xử lý",120,IncidentPresentation::processingStatus));
        table.getColumns().add(3,column("Thời gian · UTC+7",190,item->{var view=queueSummaries.get(item.id());return IncidentPresentation.occurredAt(item,view==null?null:view.firstObservedAt());}));
        table.getColumns().getFirst().setMinWidth(150);
        table.setFixedCellSize(52);
        table.setRowFactory(t->{
            javafx.scene.control.TableRow<SiemModels.Incident> row=new javafx.scene.control.TableRow<>();
            row.setOnMouseClicked(event->{if(event.getClickCount()==2&&!row.isEmpty())openIncident(row.getItem().id());});return row;
        });
        table.setOnKeyPressed(event->{if(event.getCode()==KeyCode.ENTER){
            var selected=table.getSelectionModel().getSelectedItem();if(selected!=null)openIncident(selected.id());event.consume();
        }});
        return table;
    }

    private String queueValue(SiemModels.Incident incident,String field,String fallback){
        var summary=queueSummaries.get(incident.id());if(summary==null)return fallback;
        var group=summary.observed().get(field);if(group==null||group.values().isEmpty())return fallback;
        return group.values().stream().map(SiemModels.ObservedValue::value).collect(java.util.stream.Collectors.joining(", "))+(group.hasMore()?" …":"");
    }

    private void openIncident(String id) {
        if(signingOut)return;
        if(id.equals(openIncidentId) && incidentStage!=null){incidentStage.show();incidentStage.toFront();return;}
        confirmDraft(()->{
            if(detailEvidence!=null)detailEvidence.dispose();
            if(detailTimeline!=null)detailTimeline.dispose();
            closeDetailV2();preferredResponseAccountId=null;responseReason=null;
            openIncidentId=id;draftNote=null;draftError=null;
            if(incidentStage==null){
                incidentStage=new Stage();incidentStage.initOwner(contentHost.getScene().getWindow());
                incidentStage.setResizable(true);
                incidentDetail=new VBox(12);incidentDetail.getStyleClass().add("detail-panel");
                incidentDetail.setMinHeight(0);incidentDetail.setFillWidth(true);
                Scene scene=new Scene(incidentDetail);scene.getStylesheets().add(FlareSecurityApp.class.getResource("/css/siem.css").toExternalForm());
                incidentStage.setScene(scene);
                var screens=javafx.stage.Screen.getScreensForRectangle(contentHost.getScene().getWindow().getX(),contentHost.getScene().getWindow().getY(),1,1);
                var bounds=(screens.isEmpty()?javafx.stage.Screen.getPrimary():screens.getFirst()).getVisualBounds();
                incidentStage.setWidth(Math.min(1280,bounds.getWidth()-48));incidentStage.setHeight(Math.min(820,bounds.getHeight()-48));
                incidentStage.setMinWidth(Math.min(760,bounds.getWidth()-48));incidentStage.setMinHeight(Math.min(540,bounds.getHeight()-48));
                incidentStage.setX(bounds.getMinX()+(bounds.getWidth()-incidentStage.getWidth())/2);
                incidentStage.setY(bounds.getMinY()+(bounds.getHeight()-incidentStage.getHeight())/2);
                incidentStage.setOnCloseRequest(event->{event.consume();confirmDraft(this::closeIncidentWindow);});
                scene.addEventHandler(javafx.scene.input.KeyEvent.KEY_PRESSED,event->{
                    if(event.getCode()==KeyCode.F11){incidentStage.setFullScreen(!incidentStage.isFullScreen());event.consume();}
                });
            }
            incidentDetail.getChildren().setAll(stateLabel("Đang tải tình huống…","muted"));
            incidentStage.setTitle("Incident · "+IncidentPresentation.shortId(id));incidentStage.show();incidentStage.toFront();loadIncidentDetail(id);
        });
    }
    private void confirmDraft(Runnable next) {
        if(noteSaving)return;
        if(draftNote==null || draftNote.getText().isBlank()){next.run();return;}
        ButtonType save=new ButtonType("Lưu"),discard=new ButtonType("Bỏ thay đổi"),cancel=new ButtonType("Hủy",javafx.scene.control.ButtonBar.ButtonData.CANCEL_CLOSE);
        Alert dialog=new Alert(Alert.AlertType.CONFIRMATION,"Ghi chú chưa lưu của "+openIncidentId,save,discard,cancel);
        if(incidentStage!=null)dialog.initOwner(incidentStage);
        dialog.setHeaderText("Lưu ghi chú trước khi chuyển hoặc đóng ca?");
        ButtonType choice=dialog.showAndWait().orElse(cancel);
        if(choice==discard){draftNote.clear();next.run();}else if(choice==save)saveDraft(next);
    }
    private void saveDraft(Runnable next) {
        if(noteSaving || draftNote==null || draftNote.getText().isBlank())return;
        String id=openIncidentId;TextArea note=draftNote;Label error=draftError;
        String content=note.getText();noteSaving=true;note.setDisable(true);error.setText("Saving note…");
        api.addNote(id,content).whenComplete((saved,failure)->Platform.runLater(()->{
            noteSaving=false;if(signingOut || !Objects.equals(openIncidentId,id))return;
            note.setDisable(false);
            if(failure!=null){error.setText(message(failure));return;}
            note.clear();error.setText("Saved");next.run();
        }));
    }
    private void loadIncidentDetail(String id) {
        if(signingOut || incidentDetail==null || !Objects.equals(openIncidentId,id))return;
        long generation=++detailGeneration;
        var future=api.incident(id).thenCompose(detail->{
            var history="CLOSED".equals(detail.incident().status())?api.incidentHistory(id):CompletableFuture.<List<SiemModels.History>>completedFuture(List.of());
            var events=api.incidentSecurityEvents(id).exceptionally(ignored->
                    new SiemModels.Page<>(List.of(),0,50,0,0,false));
            return history.thenCombine(events,(items,page)->new IncidentBundle(detail,List.of(),List.of(),items,
                    page.content(),page.totalElements(),List.of()))
                    .thenCombine(api.incidentIpIntelligence(id).exceptionally(ignored->List.of()),(bundle,intel)->
                            new IncidentBundle(bundle.detail,bundle.alerts,bundle.logs,bundle.history,
                                    bundle.securityEvents,bundle.totalSecurityEvents,intel));
        });
        future.whenComplete((bundle,failure)->Platform.runLater(()->{
            if(signingOut || generation!=detailGeneration || !Objects.equals(openIncidentId,id) || incidentDetail==null)return;
            if(failure!=null){
                if(incidentDetail.getChildren().isEmpty())incidentDetail.getChildren().add(stateLabel(message(failure),"error-text"));
                else if(draftError!=null)draftError.setText(message(failure));
                return;
            }
            String draft=draftNote==null?"":draftNote.getText();String savedReason=responseReason==null?"":responseReason.getText();
            Object savedConclusion=incidentDetail.lookup("#incident-conclusion") instanceof ComboBox<?> choice?choice.getValue():null;
            if(incidentDetail.lookup("#response-account-choice") instanceof ComboBox<?> accounts&&accounts.getValue() instanceof SiemModels.ResponseAccount account)preferredResponseAccountId=account.id();
            closeDetailV2();
            String selectedTab=incidentDetail.lookup("#incident-tabs") instanceof TabPane tabs&&tabs.getSelectionModel().getSelectedItem()!=null?tabs.getSelectionModel().getSelectedItem().getId():null;
            if(detailEvidence!=null)detailEvidence.dispose();
            if(detailTimeline!=null)detailTimeline.dispose();
            incidentDetail.getChildren().setAll(incidentDetailNodes(bundle));draftNote.setText(draft);responseReason.setText(savedReason);
            if(savedConclusion!=null&&incidentDetail.lookup("#incident-conclusion") instanceof ComboBox<?> choice){@SuppressWarnings("unchecked") var typed=(ComboBox<Object>)choice;typed.setValue(savedConclusion);}
            if(selectedTab!=null&&incidentDetail.lookup("#incident-tabs") instanceof TabPane tabs)
                tabs.getTabs().stream().filter(tab->selectedTab.equals(tab.getId())).findFirst().ifPresent(tab->tabs.getSelectionModel().select(tab));
        }));
    }
    private TitledPane section(String title,Node body,boolean expanded) {
        TitledPane pane=new TitledPane();pane.setContent(body);pane.setExpanded(expanded);pane.setAnimated(false);
        pane.textProperty().bind(javafx.beans.binding.Bindings.when(pane.expandedProperty()).then("▲  "+title).otherwise("▼  "+title));
        return pane;
    }
    private List<Node> incidentDetailNodes(IncidentBundle bundle) {
        SiemModels.Incident incident=bundle.detail.incident();
        if (incidentStage != null) incidentStage.setTitle("Incident · " + IncidentPresentation.displayCode(incident));
        Label title=stateLabel(IncidentPresentation.scenario(incident),"detail-title");
        Label identity=stateLabel("","detail-meta");
        Label network=stateLabel("Nguồn workflow: "+safe(incident.sourceIp())+"\nĐích / server: chưa có dữ liệu quan sát","detail-meta");
        Label accounts=stateLabel("Tài khoản liên quan (workflow): "+safe(incident.targetUserId())+"\nNgười thực hiện: Chưa có trong log","detail-meta");
        Label signal=stateLabel("","reason-box");
        Label response=stateLabel(IncidentPresentation.assignment(incident),"detail-meta");
        boolean fixture=incident.classificationReason()!=null&&incident.classificationReason().contains("DEMO_ONLY_WORKFLOW_FIXTURE");
        String provenance=fixture?"WORKFLOW FIXTURE":safe(incident.origin());
        identity.setText(SocFormat.label(incident.severity())+" · "+SocFormat.label(incident.status())+" · "+SocFormat.label(provenance)+"\n"+IncidentPresentation.times(incident)+" (UTC+7) · "+IncidentPresentation.displayCode(incident));
        identity.setTooltip(new javafx.scene.control.Tooltip("UTC+7 "+safeTime(incident.firstSeen())+" → "+safeTime(incident.lastSeen())));
        signal.setText("Rule: "+IncidentPresentation.ruleName(incident.ruleId())+(fixture?"\nCa thực hành; không có log phát hiện live.":""));
        signal.setTooltip(new javafx.scene.control.Tooltip(safe(incident.ruleId()) + "\n" + safe(incident.classificationReason())));
        Label evidenceState=stateLabel("Đang đối chiếu bằng chứng…","muted");
        HBox facts=new HBox(16,network,accounts,signal);facts.getChildren().forEach(n->{HBox.setHgrow(n,Priority.ALWAYS);((javafx.scene.layout.Region)n).setPrefWidth(380);});
        VBox summary=new VBox(8,title,identity,facts,evidenceState);summary.getStyleClass().add("investigation-header");
        for(Label label:List.of(title,identity,network,accounts,signal,evidenceState)){label.setMinHeight(javafx.scene.layout.Region.USE_PREF_SIZE);label.setMaxWidth(Double.MAX_VALUE);}
        summary.setMinHeight(javafx.scene.layout.Region.USE_PREF_SIZE);facts.setMinHeight(javafx.scene.layout.Region.USE_PREF_SIZE);

        long summaryGeneration=detailGeneration;
        var summaryRequest=api.investigationSummary(incident.id());
        summaryRequest.whenComplete((view,error)->Platform.runLater(()->{
            if(signingOut||summaryGeneration!=detailGeneration||!Objects.equals(openIncidentId,incident.id()))return;
            if(error!=null){evidenceState.setText("Chưa tải được ELK summary; giữ thông tin workflow.");return;}
            title.setText(IncidentPresentation.scenario(incident,view.observed(),view.sourceStatus()));
            var observedAt=view.firstObservedAt();
            identity.setText(SocFormat.label(incident.severity())+" · "+SocFormat.label(incident.status())+" · "+SocFormat.label(provenance)+"\n" +IncidentPresentation.times(incident)+"\nLog đầu tiên: "+SocFormat.time(observedAt)+" (UTC+7) · "+IncidentPresentation.displayCode(incident));
            identity.setTooltip(new javafx.scene.control.Tooltip("Mốc ca: "+localBusinessTime(incident.firstSeen())+" (VN). Thời gian log là log trực tiếp sớm nhất còn lưu trong phạm vi bằng chứng."));
            String observedSource=observedValues(view,"source.ip");
            boolean sourceMissing="Không ghi nhận".equals(observedSource);
            String workflowSource=incident.sourceIp();String sourceText=sourceMissing?"IP nguồn (workflow): "+safe(workflowSource):"IP nguồn (ELK): "+observedSource;
            if(!sourceMissing&&workflowSource!=null&&!observedSource.equals(workflowSource))sourceText+="\nWorkflow: "+workflowSource;
            network.setText(sourceText+"\nĐích: "+observedValues(view,"destination.ip")+" · port "+observedValues(view,"destination.port")
                +"\nServer quan sát: "+observedValues(view,"server.ip")+" · port "+observedValues(view,"server.port"));
            String target=observedValues(view,"target.user.id"),actorId=observedValues(view,"user.id"),session=observedValues(view,"session.pseudonym");
            String accountText="Người thực hiện: "+observedValues(view,"user.name")+" ["+actorId+"]\nTài khoản bị tác động: "+target;
            if(incident.targetUserId()!=null&&!incident.targetUserId().equals(target))accountText+="\nWorkflow: "+incident.targetUserId();
            accounts.setText(accountText+"\nSession: "+(session.length()>20?session.substring(0,16)+"…":session));
            signal.setText("Rule: "+IncidentPresentation.ruleName(incident.ruleId())+"\nAction: "+observedValues(view,"event.action")
                +" · "+observedValues(view,"event.outcome")+"\nHTTP: "+observedValues(view,"http.response.status_code")
);
            String clues=java.util.stream.Stream.of("event.reason","error.message","message").filter(key->view.observed().containsKey(key)&&!view.observed().get(key).values().isEmpty()).map(key->observedValues(view,key)).collect(java.util.stream.Collectors.joining(" · "));
            if(!clues.isBlank())signal.setText(signal.getText()+"\n"+clues);
            if("NO_DETECTION_LOG".equals(view.sourceStatus())||"UNAVAILABLE".equals(view.sourceStatus())||"DISABLED".equals(view.sourceStatus())){
                network.setText("IP nguồn (workflow): "+safe(incident.sourceIp())+"\nĐích / server: chưa có bằng chứng quan sát");
                accounts.setText("Tài khoản liên quan (workflow): "+safe(incident.targetUserId())+"\nPrincipal / session: chưa có bằng chứng quan sát");
                signal.setText("Rule: "+IncidentPresentation.ruleName(incident.ruleId()));
            }
            if(view.accountContext()!=null && view.accountContext().accounts()!=null && !view.accountContext().accounts().isEmpty())
                accounts.setText(accounts.getText()+"\nTài khoản đã xác thực cùng IP / khoảng thời gian: "+IncidentPresentation.accountContext(view.accountContext())
                    +"");
            network.setText(sourceText+"\nĐích / server: "+IncidentPresentation.target(view.targetContext()));
            network.setTooltip(new javafx.scene.control.Tooltip(observedDetails(view)));accounts.setTooltip(new javafx.scene.control.Tooltip(observedDetails(view)));
            evidenceState.setText(switch(view.sourceStatus()){case "NO_DETECTION_LOG"->"Không có log liên kết trực tiếp; thời gian phía trên là mốc phát hiện của ca.";case "AVAILABLE"->"Bằng chứng ELK trực tiếp · summary toàn phạm vi ca";default->"Trạng thái bằng chứng: "+view.sourceStatus();});
        }));
        VBox analysis=new VBox(8);
        analysis.getChildren().add(stateLabel("Sự kiện xác thực được ghi trực tiếp từ backend; dữ liệu chỉ giới hạn trong bằng chứng đã lưu.","muted"));
        if(bundle.securityEvents.isEmpty())analysis.getChildren().add(stateLabel("Không có sự kiện xác thực liên quan được lưu cho ca này.","muted"));
        for(var event:bundle.securityEvents)analysis.getChildren().add(stateLabel(
                safeTime(event.eventTimestamp())+" · "+safe(event.eventType())+" / "+safe(event.action())+" · "+safe(event.outcome())
                        +"\nIP "+safe(event.sourceIp())+" · "+safe(event.routeGroup())+" · HTTP "+safe(event.httpStatus()==null?null:event.httpStatus().toString())
                        +" · trace "+safe(event.traceId()),"note-card"));
        if(bundle.totalSecurityEvents>bundle.securityEvents.size())analysis.getChildren().add(stateLabel(
                "Hiển thị "+bundle.securityEvents.size()+" / "+bundle.totalSecurityEvents+" sự kiện; mở timeline để kiểm tra bằng chứng ELK bổ sung.","muted"));
        for(var intel:bundle.ipIntelligence)analysis.getChildren().add(stateLabel(intel.ipAddress()+" · "+intel.provider()+" · "+intel.status()+" · "+safe(intel.dataProvenance()),"note-card"));
        draftNote=new TextArea();draftNote.setPromptText("Ghi chú điều tra · tối đa 2000 ký tự");draftNote.setPrefRowCount(4);
        TextArea actionReason=new TextArea();responseReason=actionReason;actionReason.setPromptText("Lý do xử lý / khóa tài khoản");actionReason.setPrefRowCount(3);
        draftError=stateLabel("","error-text");
        ComboBox<String> conclusion=new ComboBox<>();conclusion.setId("incident-conclusion");conclusion.getItems().addAll("TRUE_POSITIVE","FALSE_POSITIVE");
        conclusion.setConverter(new javafx.util.StringConverter<>() {
            public String toString(String value){return value==null?"":value.equals("TRUE_POSITIVE")?"True":"False-positive";}
            public String fromString(String value){return value.equals("True")?"TRUE_POSITIVE":"FALSE_POSITIVE";}
        });conclusion.setPromptText("Chọn kết luận sau điều tra");conclusion.getSelectionModel().clearSelection();
        FlowPaneActions actions=new FlowPaneActions();boolean responder=canRespond();
        boolean assigned=signedInUser!=null&&signedInUser.id().equals(incident.assigneeUserId());
        if("NEW".equals(incident.status()))actions.add(actionButton("Claim",()->transition(incident,"CLAIM",null,null,draftError)));
        if(assigned&&"IN_PROGRESS".equals(incident.status())){
            actions.add(actionButton("Bỏ nhận ca",()->transition(incident,"UNCLAIM",actionReason.getText(),null,draftError)));
            if(responder||(!incident.missingData()&&List.of("LOW","MEDIUM").contains(incident.severity())))
                actions.add(actionButton("Xác nhận",()->{if(conclusion.getValue()==null){draftError.setText("Chọn kết luận trước khi đóng ca.");return;}transition(incident,"CLOSE",actionReason.getText(),conclusion.getValue(),draftError);}));
        }
        if(isAdminUser()&&!assigned&&"IN_PROGRESS".equals(incident.status()))
            actions.add(actionButton("Bỏ nhận ca",()->transition(incident,"UNCLAIM",actionReason.getText(),null,draftError)));
        if("CLOSED".equals(incident.status()))actions.add(actionButton("Reopen",()->transition(incident,"REOPEN",actionReason.getText(),null,draftError)));
        VBox noteInput=new VBox(8,new Label("Ghi chú điều tra"),draftNote),reasonInput=new VBox(8,new Label("Lý do thao tác"),actionReason);
        noteInput.setMinWidth(0);reasonInput.setMinWidth(0);noteInput.setPrefWidth(500);reasonInput.setPrefWidth(500);
        HBox inputs=new HBox(12,noteInput,reasonInput);HBox.setHgrow(noteInput,Priority.ALWAYS);HBox.setHgrow(reasonInput,Priority.ALWAYS);
        VBox treatment=new VBox(10,new Label("Kết luận"),conclusion,inputs);
        VBox responseOptions=new VBox(10);
        ComboBox<SiemModels.ResponseAccount> accountChoice=new ComboBox<>();accountChoice.setPromptText("Chọn tài khoản");accountChoice.setId("response-account-choice");
        Label targetState=stateLabel("Đang xác định tài khoản…","muted");
        boolean accountPermission=responder && assigned && "IN_PROGRESS".equals(incident.status()) && !fixture;
        if (accountPermission && incident.sourceIp() != null && !incident.sourceIp().isBlank()) {
            var blockIp = actionButton("Chặn IP nguồn", () -> blockIncidentIp(incident, actionReason, draftError));
            blockIp.setId("block-incident-ip");
            responseOptions.getChildren().add(blockIp);
        }

        Button revokeSessions=actionButton("Thu hồi toàn bộ phiên",()->{var target=accountChoice.getValue();if(target!=null)confirmSessionRevocation(incident,draftError,target);});
        revokeSessions.setId("revoke-customer-sessions");revokeSessions.setDisable(true);
        ComboBox<String> duration=filterBox("15_MINUTES","1_HOUR","24_HOURS","UNTIL_REVOKED");duration.setDisable(true);
        Button isolate=actionButton("Khóa tài khoản",()->{
            var target=accountChoice.getValue();if(target==null)return;
            String reason=actionReason.getText().trim();if(reason.length()<10||reason.length()>2000){draftError.setText("Nhập lý do 10–2000 ký tự.");return;}
            Alert confirm=new Alert(Alert.AlertType.CONFIRMATION,"Khóa tài khoản "+target.username()+"? Mọi phiên sẽ bị thu hồi và tài khoản không thể đăng nhập trong thời hạn khóa.",ButtonType.CANCEL,ButtonType.OK);
            if(confirm.showAndWait().orElse(ButtonType.CANCEL)!=ButtonType.OK)return;
            String key=incident.id()+":"+incident.version()+":"+target.id()+":"+reason+":"+duration.getValue();
            String request=pendingRevocationIds.computeIfAbsent(key,k->UUID.randomUUID().toString());
            api.isolate(incident,reason,duration.getValue(),request,target.id()).whenComplete((result,failure)->Platform.runLater(()->{
                if(!Objects.equals(openIncidentId,incident.id())||signingOut)return;
                if(failure!=null)draftError.setText(message(failure));else{pendingRevocationIds.remove(key);loadIncidentDetail(incident.id());}
            }));
        });isolate.setId("isolate-customer-account");isolate.setDisable(true);
        Runnable updateAccountButtons=()->{boolean enabled=accountPermission && accountChoice.getValue()!=null;revokeSessions.setDisable(!enabled);isolate.setDisable(!enabled);duration.setDisable(!enabled);};
        accountChoice.valueProperty().addListener((observable,old,value)->updateAccountButtons.run());
        responseOptions.getChildren().addAll(targetState,accountChoice,new javafx.scene.layout.FlowPane(8,8,revokeSessions,duration,isolate));
        long targetsGeneration=detailGeneration;
        summaryRequest.whenComplete((view,failure)->Platform.runLater(()->{
            if(signingOut || targetsGeneration!=detailGeneration || !Objects.equals(openIncidentId,incident.id()))return;
            if(failure!=null || view.responseTargets()==null){targetState.setText("Không tải được tài khoản xác thực. Hãy làm mới ca.");return;}
            var targets=view.responseTargets();accountChoice.getItems().setAll(targets.accounts());
            if(preferredResponseAccountId!=null)targets.accounts().stream().filter(a->preferredResponseAccountId.equals(a.id())).findFirst().ifPresent(accountChoice::setValue);
            if(accountChoice.getValue()==null&&targets.accounts().size()==1&&!targets.hasMore())accountChoice.setValue(targets.accounts().getFirst());
            accountChoice.setVisible(targets.accounts().size()>1||targets.hasMore());accountChoice.setManaged(accountChoice.isVisible());
            if (targets.accounts().isEmpty()) {
                targetState.setText("Ca chưa có bằng chứng đăng nhập của tài khoản khách. Có thể xử lý IP nguồn sau khi nhận ca.");
            } else if ("CLOSED".equals(incident.status())) {
                targetState.setText("Ca đã đóng. Mở lại và nhận ca để xử lý tài khoản.");
            } else if (!accountPermission) {
                targetState.setText("Nhận ca trước khi xử lý tài khoản.");
            } else if (targets.accounts().size() == 1 && !targets.hasMore()) {
                targetState.setText("Tài khoản: " + targets.accounts().getFirst().username());
            } else {
                targetState.setText("Chọn tài khoản cần xử lý trong ca này."
                        + (targets.hasMore() ? " Danh sách hiển thị tối đa 100 tài khoản." : ""));
            }
            accountChoice.setDisable(!accountPermission);updateAccountButtons.run();
        }));
        VBox sessionsHost=new VBox(8);responseOptions.getChildren().add(sessionsHost);var currentSessions=new java.util.concurrent.atomic.AtomicReference<com.flarefitness.monitor.ui.SessionPane>();
        accountChoice.valueProperty().addListener((o,old,target)->{var previous=currentSessions.getAndSet(null);if(previous!=null)previous.close();sessionsHost.getChildren().clear();if(target!=null){var pane=new com.flarefitness.monitor.ui.SessionPane(api,incident,target,accountPermission,()->loadIncidentDetail(incident.id()));currentSessions.set(pane);detailV2Components.add(pane);sessionsHost.getChildren().setAll(pane);}});
        // A completed future queues target population, so the listener above is installed before it executes.
        VBox containment=new VBox(8,stateLabel("Đang tải trạng thái cô lập…","muted"));responseOptions.getChildren().add(containment);
        long actionGeneration=detailGeneration;
        api.containment(incident.id()).whenComplete((items,failure)->Platform.runLater(()->{
            if(signingOut || !Objects.equals(openIncidentId,incident.id()) || actionGeneration!=detailGeneration)return;
            containment.getChildren().clear();
            if(failure!=null){containment.getChildren().add(stateLabel(message(failure),"error-text"));return;}
            List<SiemModels.ContainmentAction> active=items.stream().filter(a->"APPLIED".equals(a.status()) && (a.expiresAt()==null || a.expiresAt().isAfter(LocalDateTime.now(ZoneOffset.UTC)))).toList();
            response.setText(IncidentPresentation.assignment(incident)+"\nCô lập tài khoản đang hiệu lực ("+active.size()+"): "+(active.isEmpty()?"Không có":active.stream().map(a->a.targetUserId()+" · "+(a.expiresAt()==null?"Đến khi gỡ":safeTime(a.expiresAt())+" UTC+7")).collect(java.util.stream.Collectors.joining("; "))));
            for(var action:items){
                if(!"CLOSED".equals(incident.status())&&!active.contains(action)&&!List.of("PENDING","FAILED").contains(action.status()))continue;
                Label value=stateLabel(action.status()+" · "+action.targetUserId()+" · "+(action.expiresAt()==null?"Đến khi gỡ":safeTime(action.expiresAt()))+"\n"+action.reason(),"note-card");containment.getChildren().add(value);
                if(responder&&"APPLIED".equals(action.status()))containment.getChildren().add(actionButton("Gỡ cô lập",()->{
                    TextInputDialog reason=new TextInputDialog();reason.setHeaderText("Lý do gỡ cô lập (ít nhất 10 ký tự)");
                    reason.showAndWait().filter(r->r.trim().length()>=10).ifPresent(r->{String key=action.id()+":"+action.version()+":"+r;String request=pendingRevocationIds.computeIfAbsent(key,k->UUID.randomUUID().toString());
                        api.release(action,r,request).whenComplete((result,error)->Platform.runLater(()->{if(!Objects.equals(openIncidentId,incident.id())||signingOut)return;if(error!=null)draftError.setText(message(error));else{pendingRevocationIds.remove(key);loadIncidentDetail(incident.id());}}));});
                }));
            }
        }));
        VBox savedNotes=new VBox(8);
        if(!bundle.detail.notes().isEmpty())savedNotes.getChildren().add(stateLabel("Ghi chú đã lưu","section-title"));
        bundle.detail.notes().forEach(n->savedNotes.getChildren().add(stateLabel(n.authorUserId()+" · "+localBusinessTime(n.createdAt())+"\n"+n.content(),"note-card")));
        VBox handling=new VBox(10,stateLabel("Xử lý", "section-title"),response,treatment,actions,draftError,responseOptions,savedNotes);
        handling.setId("incident-treatment");handling.getStyleClass().add("response-panel");
        VBox information=new VBox(16,summary);
        if(!bundle.securityEvents.isEmpty()||!bundle.ipIntelligence.isEmpty())information.getChildren().add(section("Phân tích liên quan",analysis,false));
        information.getChildren().add(handling);
        VBox automatic=new VBox(8);automatic.setId("incident-automation");
        api.v2Read("/automation/incidents/"+incident.id()).whenComplete((data,error)->Platform.runLater(()->{
            if(signingOut||!Objects.equals(openIncidentId,incident.id())||error!=null)return;
            for(var decision:data.path("decisions"))automatic.getChildren().add(stateLabel("SYSTEM · "+decision.path("action").asText()+" · "+decision.path("state").asText()+"\n"+decision.path("reason").asText()+"\nMục tiêu: "+decision.path("target").asText()+" · Policy: "+decision.path("policy_version").asText("—"),"note-card"));
            if(data.path("decisions").isEmpty())for(var candidate:data.path("candidates"))if(candidate.path("reason").isTextual())automatic.getChildren().add(stateLabel("Không tự xử lý: "+candidate.path("reason").asText(),"muted"));
            if(!automatic.getChildren().isEmpty())automatic.getChildren().addFirst(stateLabel("Phản ứng tự động đã lưu","section-title"));
        }));
        information.getChildren().add(automatic);
        var expandedInvestigation=new com.flarefitness.monitor.ui.InvestigationPane(api,incident.id(),this::openIncident);detailV2Components.add(expandedInvestigation);information.getChildren().add(section("Bằng chứng và liên kết ca",expandedInvestigation,false));
        if("CLOSED".equals(incident.status())){
            VBox history=new VBox(8,stateLabel("Quá trình xử lý đã hoàn tất","section-title"));history.setId("incident-handling-history");
            bundle.history.stream().sorted(java.util.Comparator.comparing(SiemModels.History::createdAt)).forEach(h->history.getChildren().add(stateLabel(localBusinessTime(h.createdAt())+" · "+h.action()+" · "+safe(h.actorUserId())+"\n"+safe(h.detail()),"note-card")));
            if(bundle.history.isEmpty())history.getChildren().add(stateLabel("Chưa có lịch sử xử lý được lưu.","muted"));
            information.getChildren().add(history);
        }
        ScrollPane informationScroll=new ScrollPane(information);informationScroll.setFitToWidth(true);informationScroll.setMinWidth(0);informationScroll.setId("incident-information-scroll");
        Tab details=new Tab("Thông tin log",informationScroll);
        details.setId("incident-information-tab");details.setClosable(false);
        TabPane body=new TabPane(details);body.setId("incident-tabs");body.setMinWidth(0);body.setMinHeight(0);VBox.setVgrow(body,Priority.ALWAYS);
        Button refresh=secondaryButton("↻ Làm mới ca",()->loadIncidentDetail(incident.id()));
        Button copy=secondaryButton("Sao chép ID đầy đủ",()->{var data=new javafx.scene.input.ClipboardContent();data.putString(incident.id());javafx.scene.input.Clipboard.getSystemClipboard().setContent(data);});
        Button fullscreen=secondaryButton("Toàn màn hình",()->{if(incidentStage!=null)incidentStage.setFullScreen(!incidentStage.isFullScreen());});
        fullscreen.setId("incident-fullscreen");fullscreen.setAccessibleText("Bật hoặc thoát toàn màn hình incident (F11)");
        return List.of(new HBox(8,refresh,copy,fullscreen),body);
    }
    private void blockIncidentIp(SiemModels.Incident incident, TextArea reasonInput, Label feedback) {
        String reason = reasonInput.getText().trim();
        if (reason.length() < 10 || reason.length() > 500) {
            feedback.setText("Nhập lý do chặn IP từ 10 đến 500 ký tự.");
            return;
        }
        var confirm = new javafx.scene.control.ChoiceDialog<>(15, List.of(15, 60, 1440));
        if (incidentStage != null) confirm.initOwner(incidentStage);
        confirm.setTitle("Chặn IP nguồn");
        confirm.setHeaderText("Chặn " + incident.sourceIp()
                + "? Thao tác ảnh hưởng các thiết bị dùng chung IP.");
        confirm.setContentText("Thời hạn (phút)");
        long generation = detailGeneration;
        confirm.showAndWait().ifPresent(minutes -> {
            if (signingOut || generation != detailGeneration) return;
            feedback.setText("Đang gửi yêu cầu chặn IP…");
            api.createIpBlock(incident.sourceIp(), reason, minutes, incident.id())
                    .whenComplete((result, failure) -> Platform.runLater(() -> {
                        if (signingOut || generation != detailGeneration) return;
                        feedback.setText(failure == null
                                ? "Đã tạo lượt chặn IP. Xem trạng thái áp dụng trong Block IP."
                                : message(failure));
                    }));
        });
    }

    private String localBusinessTime(LocalDateTime value){return SocFormat.time(value);}
    private String observedValues(SiemModels.InvestigationSummary view,String field) {
        var group=view.observed().get(field);if(group==null||group.values().isEmpty())return "Không ghi nhận";
        String values=group.values().stream().limit(2).map(SiemModels.ObservedValue::value).collect(java.util.stream.Collectors.joining(", "));
        return values+(group.values().size()>2||group.hasMore()?" … ["+group.values().size()+(group.hasMore()?"+":"")+"]":"");
    }
    private String observedDetails(SiemModels.InvestigationSummary view) {
        return view.observed().entrySet().stream().filter(e->!e.getValue().values().isEmpty())
            .map(e->e.getKey()+": "+e.getValue().values().stream().map(v->v.value()+" ["+v.index()+"/"+v.id()+"]").collect(java.util.stream.Collectors.joining(", "))+(e.getValue().hasMore()?" (+ thêm giá trị)":""))
            .collect(java.util.stream.Collectors.joining("\n"));
    }
    private static final class FlowPaneActions extends javafx.scene.layout.FlowPane {
        FlowPaneActions(){super(8,8);}void add(Node node){getChildren().add(node);}
    }


    static String geoSummary(List<SiemModels.ElasticDocument> documents) {
        for (SiemModels.ElasticDocument document : documents) {
            Object country = nested(document.source(), "source", "geo", "country_name");
            Object city = nested(document.source(), "source", "geo", "city_name");
            Object asn = nested(document.source(), "source", "as", "number");
            if (country != null) {
                return "GeoIP " + (city == null ? "" : city + ", ") + country
                        + (asn == null ? "" : " · ASN " + asn);
            }
            Object scope = nested(document.source(), "flare", "source_ip_scope");
            if (scope != null) return "GeoIP không áp dụng cho IP " + scope + ".";
        }
        return "Chưa có dữ liệu GeoIP liên quan trong Elasticsearch.";
    }

    private static Object nested(Map<String, Object> source, String... keys) {
        Object direct = source.get(String.join(".", keys));
        if (direct != null) return direct;
        Object current = source;
        for (String key : keys) {
            if (!(current instanceof Map<?, ?> values)) return null;
            current = values.get(key);
        }
        return current;
    }


    private boolean canRespond() {
        String role=SiemModels.socRole(signedInUser);
        return "ADMIN".equals(role)||"SOC".equals(role);
    }

    private void transition(SiemModels.Incident incident, String action, String reason,
                            String conclusion, Label error) {
        if(noteSaving)return;
        error.setText("");
        String note="CLOSE".equals(action)&&draftNote!=null?draftNote.getText():null;
        String effectiveReason="CLOSE".equals(action)&&(reason==null||reason.isBlank())?note:reason;
        boolean closing="CLOSE".equals(action);
        if(closing){noteSaving=true;if(draftNote!=null)draftNote.setDisable(true);}
        var request="CLOSE".equals(action)?api.transitionIncident(incident,action,effectiveReason,conclusion,note)
                :api.transitionIncident(incident,action,reason,conclusion);
        request.whenComplete((updated, failure) -> Platform.runLater(() -> {
                    if(closing){noteSaving=false;if(draftNote!=null)draftNote.setDisable(false);}
                    if(signingOut || !Objects.equals(openIncidentId,incident.id()))return;
                    if (failure != null) {
                        error.setText(message(failure));
                        if (isConflict(failure) && (draftNote==null||draftNote.getText().isBlank())) loadIncidentDetail(incident.id());
                    } else {
                        if(draftNote!=null && "CLOSE".equals(action))draftNote.clear();
                        refreshIncidents();
                        loadIncidentDetail(updated.id());
                    }
                }));
    }

    private void confirmSessionRevocation(SiemModels.Incident incident, Label error,SiemModels.ResponseAccount target) {
        TextInputDialog reasonDialog = new TextInputDialog();
        reasonDialog.setTitle("Revoke customer sessions");
        reasonDialog.setHeaderText("Tài khoản " + target.username());
        reasonDialog.setContentText("Investigation reason (at least 10 characters):");
        String reason = reasonDialog.showAndWait().orElse("").trim();
        if (reason.isBlank()) return;
        if (reason.length() < 10) {
            error.setText("Enter a specific reason of at least 10 characters.");
            return;
        }
        Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION,
                "Thu hồi mọi phiên của tài khoản " + target.username()
                        + "? The customer can sign in again afterward.", ButtonType.CANCEL, ButtonType.OK);
        confirmation.setTitle("Confirm SOC response");
        confirmation.setHeaderText("Manual customer-session revocation");
        if (confirmation.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) return;
        String retryKey = incident.id() + ":" + incident.version() + ":" + target.id() + ":" + reason;
        String requestId = pendingRevocationIds.computeIfAbsent(retryKey,
                ignored -> UUID.randomUUID().toString());
        error.setText("Revoking customer sessions…");
        api.revokeCustomerSessions(incident, reason, requestId,target.id())
                .whenComplete((result, failure) -> Platform.runLater(() -> {
                    if (failure != null) {
                        error.setText(message(failure));
                        if (isConflict(failure)) {
                            pendingRevocationIds.remove(retryKey);
                            loadIncidentDetail(incident.id());
                        }
                    } else {
                        pendingRevocationIds.remove(retryKey);
                        refreshIncidents();
                        loadIncidentDetail(result.incidentId());
                    }
                }));
    }

    private boolean isConflict(Throwable failure) {
        Throwable current = failure;
        while (current != null) {
            if (current instanceof com.flarefitness.monitor.api.SiemApiException apiError
                    && apiError.getStatusCode() == 409) return true;
            current = current.getCause();
        }
        return false;
    }

    private Node logTable(List<SiemModels.ElasticDocument> items) {
        TableView<SiemModels.ElasticDocument> table = new TableView<>();
        table.getColumns().add(column("Time / source document", 260, SiemModels.ElasticDocument::id));
        table.getColumns().add(column("Index", 230, SiemModels.ElasticDocument::index));
        table.getColumns().add(column("ECS fields", 720, item -> "Use ELK Discover for the native document"));
        table.getItems().setAll(items);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        return table;
    }

    private Node geoTable(List<SiemModels.GeoBucket> items) {
        TableView<SiemModels.GeoBucket> table = new TableView<>();
        table.getStyleClass().add("soc-cell-grid");
        table.getColumns().add(column("Quốc gia", 250, item -> item.countryName() + " (" + item.countryCode() + ")"));
        table.getColumns().add(column("Vĩ độ", 160, item->SocFormat.coordinate(item.latitude(),true)));
        table.getColumns().add(column("Kinh độ", 160, item->SocFormat.coordinate(item.longitude(),false)));
        table.getColumns().add(column("Số log", 180, item->SocFormat.count(item.count())));
        table.getItems().setAll(items);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        return table;
    }


    private Node historyTable(List<SiemModels.History> items) {
        TableView<SiemModels.History> table = new TableView<>();
        table.getColumns().add(column("Time", 150, item -> SocFormat.time(item.createdAt())));
        table.getColumns().add(column("Action", 180, SiemModels.History::action));
        table.getColumns().add(column("Actor", 180, SiemModels.History::actorUserId));
        table.getColumns().add(column("Incident", 260, item -> IncidentPresentation.shortId(item.incidentId())));
        table.getColumns().add(column("Detail", 350, item -> safe(item.detail())));
        table.getItems().setAll(items);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        return table;
    }

    private Node settingsPanel(SettingsData data) {
        VBox root = new VBox(14);
        root.getStyleClass().add("panel");
        Label state = stateLabel(data.status.enabled() ? "SIEM integration enabled" : "SIEM integration disabled",
                data.status.elasticsearchAvailable() ? "status-ok" : "status-error");
        Label checkpoint = stateLabel("Last sync: " + safeTime(data.status.lastSuccessAt())
                + "\nLast error: " + safe(data.status.lastError()), "detail-meta");
        TextField windowName = new TextField();
        windowName.setPromptText("Window name (e.g. Authorized scanner demo)");
        TextField sourceIp = new TextField();
        sourceIp.setPromptText("Optional source IP");
        TextField serviceId = new TextField();
        serviceId.setPromptText("Optional service ID");
        Label windowError = stateLabel("", "error-text");
        Button declare = actionButton("Declare 60-minute test", () -> {
            if (windowName.getText().isBlank()) {
                windowError.setText("Window name is required.");
                return;
            }
            LocalDateTime starts = LocalDateTime.now(ZoneOffset.UTC);
            api.createTestWindow(windowName.getText(), sourceIp.getText(), serviceId.getText(), starts, starts.plusHours(1))
                    .whenComplete((created, failure) -> Platform.runLater(() -> {
                        if (failure != null) windowError.setText(message(failure)); else showSettings();
                    }));
        });
        HBox windowForm = new HBox(8, windowName, sourceIp, serviceId, declare);
        HBox.setHgrow(windowName, Priority.ALWAYS);
        TableView<SiemModels.TestWindow> table = new TableView<>();
        table.getColumns().add(column("Name", 220, SiemModels.TestWindow::name));
        table.getColumns().add(column("Source", 150, item -> safe(item.sourceIp())));
        table.getColumns().add(column("Service", 170, item -> safe(item.serviceId())));
        table.getColumns().add(column("Starts", 160, item -> safeTime(item.startsAt())));
        table.getColumns().add(column("Ends", 160, item -> safeTime(item.endsAt())));
        table.getColumns().add(column("Active", 90, SiemModels.TestWindow::active));
        table.getItems().setAll(data.windows);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        Button endSelected = actionButton("End selected window", () -> {
            SiemModels.TestWindow selected = table.getSelectionModel().getSelectedItem();
            if (selected == null) {
                windowError.setText("Select an active test window first.");
                return;
            }
            api.endTestWindow(selected).whenComplete((ended, failure) -> Platform.runLater(() -> {
                if (failure != null) windowError.setText(message(failure)); else showSettings();
            }));
        });
        root.getChildren().addAll(state, checkpoint);
        root.getChildren().add(stateLabel("DECLARED TEST WINDOWS", "eyebrow"));
        if (isAdminUser()) root.getChildren().addAll(windowForm, endSelected, windowError);
        root.getChildren().add(table);
        VBox.setVgrow(table, Priority.ALWAYS);
        return root;
    }




    private boolean settingsCurrent(long generation) {
        return !signingOut && "settings".equals(currentView) && settingsGeneration == generation;
    }



    private boolean isAdminUser() {
        return "ADMIN".equals(SiemModels.socRole(signedInUser));
    }

    private <T, R> TableColumn<T, R> column(String name, double width, Function<T, R> mapper) {
        TableColumn<T, R> column = new TableColumn<>(name);
        column.setPrefWidth(width);
        column.setSortable(false);
        column.setCellFactory(ignored -> new javafx.scene.control.TableCell<T,R>() {
            private final Label label=new Label();
            {setAlignment(Pos.CENTER);label.setAlignment(Pos.CENTER);label.setWrapText(true);label.setTextAlignment(javafx.scene.text.TextAlignment.CENTER);label.setMinHeight(javafx.scene.layout.Region.USE_PREF_SIZE);label.maxWidthProperty().bind(column.widthProperty().subtract(16));}
            @Override protected void updateItem(R value,boolean empty){super.updateItem(value,empty);setText(null);
                if(empty || value==null){setGraphic(null);setTooltip(null);}else{label.setText(String.valueOf(value));setGraphic(label);setTooltip(new javafx.scene.control.Tooltip(String.valueOf(value)));}}
        });
        column.setCellValueFactory(cell -> new ReadOnlyObjectWrapper<>(mapper.apply(cell.getValue())));
        return column;
    }

    @SafeVarargs
    private final <T> ComboBox<T> filterBox(T... options) {
        ComboBox<T> box = new ComboBox<>();
        box.getItems().addAll(options);
        box.getSelectionModel().selectFirst();
        return box;
    }

    private void selectFilter(ComboBox<FilterOption> box, String value) {
        box.getItems().stream().filter(option -> Objects.equals(option.value(), value)).findFirst()
                .ifPresent(option -> box.getSelectionModel().select(option));
    }

    private String filterValue(ComboBox<FilterOption> box) {
        FilterOption selected = box == null ? null : box.getValue();
        return selected == null ? null : selected.value();
    }

    private Button secondaryButton(String text, Runnable action) {
        Button button = new Button(text);
        button.getStyleClass().add("secondary-button");
        button.setOnAction(event -> action.run());
        return button;
    }

    private Button actionButton(String text, Runnable action) {
        Button button = new Button(text);
        button.getStyleClass().add("primary-button");
        button.setOnAction(event -> action.run());
        return button;
    }

    private Label stateLabel(String text, String style) {
        Label label = new Label(text);
        label.setWrapText(true);
        label.getStyleClass().add(style);
        return label;
    }

    private void showError(Throwable failure) {
        Label error = stateLabel(message(failure), "error-banner");
        if (contentHost.getChildren().isEmpty()) contentHost.getChildren().add(error);
        else contentHost.getChildren().add(0, error);
    }

    private void setContent(Node node) {
        contentHost.getChildren().setAll(node);
        VBox.setVgrow(node, Priority.ALWAYS);
    }

    private void markRefreshed() { refreshedLabel.setText("Cập nhật " + SocFormat.time(LocalDateTime.now(ZoneOffset.UTC)) + " · UTC+7"); }

    private void cancelDashboardRequests() {
        if (automationDialog != null) automationDialog.close();
        if(ruleWorkbench!=null){ruleWorkbench.close();ruleWorkbench=null;}
        settingsGeneration++;
        if(viewRequest!=null&&!viewRequest.isDone())viewRequest.cancel(true);
        if (settingsRequest != null && !settingsRequest.isDone()) settingsRequest.cancel(true);
        cancelOverviewRequest();
        cancelIncidentRequest();
    }

    private void cancelOverviewRequest() {
        overviewGeneration++;
        if (overviewRequest != null && !overviewRequest.isDone()) overviewRequest.cancel(true);
    }

    private void cancelIncidentRequest() {
        incidentGeneration++;
        if (incidentRequest != null && !incidentRequest.isDone()) incidentRequest.cancel(true);
    }

    private String safe(String value) { return value == null || value.isBlank() ? "—" : value; }
    private String safeTime(LocalDateTime value) { return SocFormat.time(value); }

    public static String message(Throwable failure) {
        Throwable value = failure;
        while ((value instanceof CompletionException || value instanceof java.util.concurrent.ExecutionException) && value.getCause() != null) {
            value = value.getCause();
        }
        return value.getMessage() == null ? value.getClass().getSimpleName() : value.getMessage();
    }

    private record FilterOption(String label, String value) {
        @Override public String toString() { return label; }
    }

    private record OverviewData(SiemModels.DashboardSummary summary, SiemModels.Status status) { }
    private record SettingsData(SiemModels.Status status, List<SiemModels.TestWindow> windows) { }
    private record IncidentBundle(
            SiemModels.IncidentDetail detail,
            List<SiemModels.AlertRef> alerts,
            List<SiemModels.ElasticDocument> logs,
            List<SiemModels.History> history,
            List<SiemModels.SecurityEventEvidence> securityEvents,
            long totalSecurityEvents,
            List<SiemModels.IpIntelligence> ipIntelligence
    ) { }
}
