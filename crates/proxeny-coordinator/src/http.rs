use std::{
    fs::{self, OpenOptions},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{MatchedPath, Request, State},
    http::Method,
    response::Response,
    routing::{MethodRouter, any},
};
use proxeny_core::{
    Rejection,
    crypto::{DeploymentId, Ed25519PubKey, is_hex},
    protocol::{IntroAction, ObjectKind, WriteAccess, community::PrivateMessageKind},
    tree::MAX_LEAVES,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::{
    storage::{self, Clock, Community, Identity, ReadKind},
    transport::{
        self, Access, CorsOriginPolicy, OriginCheck, RequestData, RoutePath, allowed_origin,
        blocking_response, check_method, conditional_value_response, error_response, health,
        mailbox_tag, path_epoch, preflight, route_not_found, value_response, with_cors,
    },
};

pub struct Config {
    pub deployment: DeploymentId,
    pub client_origin: String,
    pub steward_origin: String,
    pub steward_pubkey: Ed25519PubKey,
    pub max_leaves: usize,
}

pub struct App {
    config: Config,
    identity: Identity,
    db_path: PathBuf,
    clock: Clock,
}

impl App {
    pub fn open(data_dir: &Path, config: Config, clock: Clock) -> Result<Self> {
        validate_origin(&config.client_origin)?;
        validate_origin(&config.steward_origin)?;
        ensure!(
            config.client_origin != config.steward_origin,
            "Client and steward origins must differ"
        );
        ensure!(
            (1..=MAX_LEAVES).contains(&config.max_leaves),
            "Invalid max_leaves"
        );
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(data_dir)?;
        let db_path = data_dir.join("coordinator.sqlite");
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&db_path)?
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        let mut db = storage::connect(&db_path)?;
        let identity = storage::initialize(&mut db, config.deployment.as_str())?;
        let tx = storage::immediate(&mut db)?;
        tx.execute_batch(include_str!("storage/admin.sql"))?;
        storage::mint_capacity(&tx, &identity, config.max_leaves)?;
        tx.commit()?;
        Ok(Self {
            config,
            identity,
            db_path,
            clock,
        })
    }
}

fn validate_origin(raw: &str) -> Result<()> {
    let url = url::Url::parse(raw).context("Expected a canonical HTTP or HTTPS origin")?;
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == raw,
        "Expected a canonical HTTP or HTTPS origin"
    );
    Ok(())
}

pub async fn serve(app: App, bind: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    transport::serve(listener, router(app)).await
}

pub fn router(app: App) -> Router {
    use Route::*;

    Router::new()
        .route("/v1/health", any(health))
        .route("/v1/manifest", route(Manifest))
        .route("/v1/epochs/{epoch}/snapshot", epoch_route(Snapshot))
        .route("/v1/redeem", route(Redeem))
        .route("/v1/board/posts", route(EncryptedWrite(ObjectKind::Board)))
        .route(
            "/v1/board/comments",
            route(EncryptedWrite(ObjectKind::Comment)),
        )
        .route("/v1/board/comments/edit", route(EditBoardComment))
        .route("/v1/board/comments/delete", route(DeleteBoardComment))
        .route(
            "/v1/epochs/{epoch}/comments",
            epoch_route(|epoch| CommunityRead(epoch, ReadKind::Comments)),
        )
        .route(
            "/v1/epochs/{epoch}/comment-counts",
            epoch_route(|epoch| CommunityRead(epoch, ReadKind::CommentCounts)),
        )
        .route("/v1/board/posts/edit", route(EditBoardPost))
        .route("/v1/board/posts/delete", route(DeleteBoardPost))
        .route(
            "/v1/epochs/{epoch}/board",
            epoch_route(|epoch| CommunityRead(epoch, ReadKind::Board)),
        )
        .route("/v1/responses", route(EncryptedWrite(ObjectKind::Response)))
        .route("/v1/responses/delete", route(DeleteResponse))
        .route(
            "/v1/epochs/{epoch}/responses",
            epoch_route(|epoch| CommunityRead(epoch, ReadKind::Responses)),
        )
        .route("/v1/mailbox", route(EncryptedWrite(ObjectKind::Mailbox)))
        .route("/v1/mailbox/delete", route(DeleteMailboxMessage))
        .route(
            "/v1/epochs/{epoch}/mailbox",
            epoch_route(|epoch| CommunityRead(epoch, ReadKind::Mailbox)),
        )
        .route("/v1/intros/deposit", route(IntroDeposit))
        .route(
            "/v1/intros/accept",
            route(IntroductionAction(IntroAction::Accept)),
        )
        .route(
            "/v1/intros/ack",
            route(IntroductionAction(IntroAction::Ack)),
        )
        .route(
            "/v1/epochs/{epoch}/intros/{hid}",
            endpoint(intro_status_path),
        )
        .route("/v1/polls", route(EncryptedWrite(ObjectKind::Poll)))
        .route("/v1/polls/vote", route(PollVote))
        .route(
            "/v1/epochs/{epoch}/polls",
            epoch_route(|epoch| CommunityRead(epoch, ReadKind::Polls)),
        )
        .route("/v1/admin/epochs", route(RegisterEpoch))
        .route("/v1/admin/seal", route(Seal))
        .route("/v1/admin/hide", route(Hide))
        .route("/v1/admin/mute-persona", route(MutePersona))
        .route("/v1/admin/unmute-persona", route(UnmutePersona))
        .route("/v1/admin/policy", route(UpdatePolicy))
        .route("/v1/personas/claim", route(ClaimPersona))
        .route("/v1/personas/activate", route(ActivatePersona))
        .route("/v1/personas/burn", route(BurnPersona))
        .route(
            "/v1/epochs/{epoch}/personas",
            epoch_route(|epoch| CommunityRead(epoch, ReadKind::Personas)),
        )
        .fallback(async || error_response(&route_not_found().into()))
        .with_state(Arc::new(app))
}

#[derive(Clone)]
enum Route {
    Manifest,
    Snapshot(i64),
    Redeem,
    EncryptedWrite(ObjectKind),
    EditBoardPost,
    EditBoardComment,
    DeleteBoardComment,
    DeleteBoardPost,
    DeleteResponse,
    DeleteMailboxMessage,
    CommunityRead(i64, ReadKind),
    IntroDeposit,
    IntroductionAction(IntroAction),
    IntroStatus(i64, String),
    PollVote,
    RegisterEpoch,
    Seal,
    Hide,
    MutePersona,
    UnmutePersona,
    UpdatePolicy,
    ClaimPersona,
    ActivatePersona,
    BurnPersona,
}

impl Route {
    const fn access(&self) -> Access {
        match self {
            Self::Manifest | Self::Snapshot(_) => {
                Access::PublicRead(CorsOriginPolicy::ClientOrSteward)
            }
            Self::CommunityRead(..) | Self::IntroStatus(..) => Access::CommunityRead,
            Self::ClaimPersona
            | Self::ActivatePersona
            | Self::BurnPersona
            | Self::Redeem
            | Self::EditBoardComment
            | Self::DeleteBoardComment
            | Self::EditBoardPost
            | Self::DeleteBoardPost
            | Self::DeleteResponse
            | Self::DeleteMailboxMessage
            | Self::EncryptedWrite(_)
            | Self::IntroDeposit
            | Self::IntroductionAction(_)
            | Self::PollVote => Access::ClientWrite,
            Self::RegisterEpoch
            | Self::Seal
            | Self::Hide
            | Self::MutePersona
            | Self::UnmutePersona
            | Self::UpdatePolicy => Access::StewardWrite,
        }
    }
}

fn route(route: Route) -> MethodRouter<Arc<App>> {
    endpoint(move |_| Ok(route))
}

fn epoch_route(
    route: impl FnOnce(i64) -> Route + Clone + Send + Sync + 'static,
) -> MethodRouter<Arc<App>> {
    endpoint(move |path| Ok(route(path_epoch(path.parameter("epoch"))?)))
}

fn endpoint(
    resolve: impl FnOnce(RoutePath<'_>) -> Result<Route, Rejection> + Clone + Send + Sync + 'static,
) -> MethodRouter<Arc<App>> {
    any(
        move |State(app): State<Arc<App>>, pattern: MatchedPath, request: Request| async move {
            let route = match resolve(RoutePath::new(&pattern, request.uri())) {
                Ok(route) => route,
                Err(error) => return error_response(&error.into()),
            };
            serve_route(app, route, request).await
        },
    )
}

fn intro_status_path(path: RoutePath<'_>) -> Result<Route, Rejection> {
    let hid = path.parameter("hid");
    if !is_hex(hid, 32) {
        return Err(route_not_found());
    }
    let epoch = path_epoch(path.parameter("epoch"))?;
    Ok(Route::IntroStatus(epoch, hid.to_owned()))
}

async fn serve_route(app: Arc<App>, route: Route, request: Request) -> Response {
    let access = route.access();
    let origin = match allowed_origin(
        request.headers(),
        access.origin_policy(),
        &app.config.client_origin,
        &app.config.steward_origin,
    ) {
        Ok(origin) => origin,
        Err(error) => return with_cors(error_response(&error.into()), OriginCheck::Absent),
    };
    if request.method() == Method::OPTIONS {
        let response = preflight(request.headers(), access, &origin)
            .unwrap_or_else(|error| error_response(&error));
        return with_cors(response, origin);
    }
    let method = access.method();
    let request = RequestData::read(request, &method).await;
    let response = blocking_response(move || {
        let result = handle_route(&app, route, access, &request);
        match access {
            Access::PublicRead(_) | Access::CommunityRead => {
                conditional_value_response(&request.headers, result)
            }
            Access::ClientWrite | Access::StewardWrite => value_response(result),
        }
    })
    .await;
    with_cors(response, origin)
}

fn handle_route(app: &App, route: Route, access: Access, request: &RequestData) -> Result<Value> {
    check_method(request, &access.method())?;
    request.body()?;
    let now = (app.clock)()?;
    let mut db = storage::connect(&app.db_path)?;
    match access {
        Access::PublicRead(_) | Access::CommunityRead | Access::ClientWrite => {}
        Access::StewardWrite => {
            let scope = format!("steward:{}", app.identity.deployment);
            // Consume valid nonces once, including for commands rejected by the operation.
            storage::consume_nonce(
                &mut db,
                request.signed(&scope)?,
                app.config.steward_pubkey.as_str(),
                now,
            )?;
        }
    }
    let mut community = Community {
        db: &mut db,
        identity: &app.identity,
        max_leaves: app.config.max_leaves,
        clock: app.clock,
    };
    match route {
        Route::Manifest => community.manifest(),
        Route::Snapshot(epoch) => community.snapshot(epoch),
        Route::Redeem => {
            let (tx, decision) = community.redeem(&request.json()?, now, WriteAccess::Writable)?;
            tx.commit()?;
            Ok(json!({"status": decision.status()}))
        }
        Route::EncryptedWrite(kind) => community
            .encrypted_write(kind, &request.json()?, now, |_| Ok(()))?
            .commit(),
        Route::EditBoardComment => community.edit_board_item(
            proxeny_core::protocol::community::BoardItemKind::Comment,
            &request.json()?,
            now,
        ),
        Route::DeleteBoardComment => community.delete_board_item(
            proxeny_core::protocol::community::BoardItemKind::Comment,
            &request.json()?,
        ),
        Route::EditBoardPost => community.edit_board_post(&request.json()?, now),
        Route::DeleteBoardPost => community.delete_board_post(&request.json()?),
        Route::DeleteResponse => {
            community.delete_private_message(PrivateMessageKind::Response, &request.json()?)
        }
        Route::DeleteMailboxMessage => {
            community.delete_private_message(PrivateMessageKind::Mailbox, &request.json()?)
        }
        Route::CommunityRead(epoch, kind @ (ReadKind::Mailbox | ReadKind::Comments)) => community
            .read_community(
                kind,
                epoch,
                mailbox_tag(&request.uri)?,
                request.read_token(),
            ),
        Route::CommunityRead(epoch, kind) => {
            community.read_community(kind, epoch, None, request.read_token())
        }
        Route::IntroDeposit => community
            .intro_deposit(&request.json()?, now, |_| Ok(()))?
            .commit(),
        Route::IntroductionAction(action) => community.intro_action(&request.json()?, action),
        Route::IntroStatus(epoch, hid) => community.intro_status(epoch, &hid, request.read_token()),
        Route::PollVote => community.poll_vote(&request.json()?, |_| Ok(()))?.commit(),
        Route::RegisterEpoch => community.register_epoch(&request.json()?, now),
        Route::Seal => community.seal(&request.json()?),
        Route::Hide => community.hide(&request.json()?),
        Route::MutePersona => community.mute_persona(&request.json()?),
        Route::UnmutePersona => community.unmute_persona(&request.json()?),
        Route::UpdatePolicy => community.update_policy(&request.json()?),
        Route::ClaimPersona => community
            .claim_persona(&request.json()?, now, |_| Ok(()))?
            .commit(),
        Route::ActivatePersona => community
            .activate_persona(&request.json()?, |_| Ok(()))?
            .commit(),
        Route::BurnPersona => community.burn_persona(&request.json()?),
    }
}
