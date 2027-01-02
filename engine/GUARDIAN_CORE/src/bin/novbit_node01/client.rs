//! Link of a local program (miner, wallet) with the node of this computer, through the node directory.
use std::{fs,path::Path,time::Duration};
use ed25519_dalek::SigningKey;
use super::{reseau,wire::{self,err,Peer},R};
pub struct Client{cle:SigningKey,dossier:std::path::PathBuf}
impl Client{
    pub fn ouvrir(d:&str)->R<Self>{let d=Path::new(d);let k=fs::read(d.join("local.key")).map_err(|_|"node directory not found, or node never started with this program version")?;Ok(Self{cle:SigningKey::from_bytes(&k.try_into().map_err(|_|"local key size")?),dossier:d.to_path_buf()})}
    /// The port may change when the node restarts: read again each time.
    pub fn demander(&self,op:u8,x:&[u8])->R<Vec<u8>>{let t=fs::read_to_string(self.dossier.join("access.txt")).map_err(err)?;let mut m=t.split_whitespace();let p=Peer{address:wire::address(m.next().ok_or("access.txt")?,false)?,key:wire::unhex32(m.next().ok_or("access.txt")?)?};if !p.address.ip().is_loopback(){return Err("access.txt must name this computer".into());}
        reseau::demander(&p,&self.cle,op,x,Duration::from_secs(30))}
}
