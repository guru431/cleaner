//! Shared static terms for layers 1–3. Avoid rebuilding the same sets from
//! Python for every short input and every additional pass of the pipeline.
//! Context is significant. In particular a URL-specific service account
//! does not exclude the same spelling as an AD domain.
use super::Words;
use std::sync::LazyLock;

fn words(source: &str) -> Words {
    source.split_whitespace().map(str::to_owned).collect()
}

pub(super) static PROSE: LazyLock<Words> = LazyLock::new(|| {
    words(
        "это is was not see не см минимум рабочий строка набор комбинация сочетание слово фраза \
         дата номер имя фамилия the a an this that it same your my our his her their any one at of \
         for from in on to by with without as like and or but also only just still are be has have \
         will should must can never minimum min maximum more less old new empty blank temporary \
         current previous initial usual standard unchanged changed expired reset sent stored here \
         there below above attached needs needed please incorrect wrong invalid error unknown \
         expires missing updated n/a tbd todo isn doesn don didn wasn",
    )
});

pub(super) static BLOCKED: LazyLock<Words> = LazyLock::new(|| {
    words(
        "true false yes no none null nil on off required optional enabled disabled bearer basic \
         string text prompt да нет ok",
    )
});

#[cfg(feature = "python")]
pub(super) static SECRET_OBJECTS: LazyLock<Words> = LazyLock::new(|| {
    words("self this cls settings config cfg os env process options opts args params")
});

pub(super) static EXCLUDED: LazyLock<Words> = LazyLock::new(|| {
    let mut values = words(
        "str string int bool boolean any object dict list none null nil undefined bytes float tuple \
         set union sequence mapping path uuid foo bar baz true false yes no on off required \
         optional enabled disabled user users username login name id uid me self current anonymous \
         unknown example demo password pass secret text value hello hi hey thanks ok okay test \
         email mail windows vpn ad ldap sso domain local na agent",
    );
    values.extend(PROSE.iter().cloned());
    values
});

pub(super) static SERVICE_ACCOUNTS: LazyLock<Words> = LazyLock::new(|| {
    words(
        "sa ubuntu centos debian fedora ec2-user azureuser vagrant pi postgres mysql mariadb oracle \
         redis mongodb nginx www-data apache httpd git gitlab-runner jenkins docker node daemon bin \
         sys ftp sshd mail elastic kibana grafana prometheus",
    )
});

pub(super) static LOGIN_OBJECTS: LazyLock<Words> = LazyLock::new(|| {
    words(
        "self this cls request req ctx context config cfg settings os env process options opts args \
         params session auth g current user data form props",
    )
});

pub(super) static URL_LOGINS: LazyLock<Words> = LazyLock::new(|| {
    words(
        "git anonymous ftp oauth2 postgres mysql ubuntu ec2-user app user sa x-access-token \
         x-oauth-basic gitlab-ci-token login username name имя логин пользователь",
    )
});

#[cfg(feature = "python")]
pub(super) static PROFILE_NAMES: LazyLock<Words> = LazyLock::new(|| {
    words("name username user yourname your_name you login имя логин пользователь")
});
