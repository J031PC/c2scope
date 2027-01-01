# Environment for the 19.16.27030-x86 port on this Mac (source it): CrossOver's wine needs its bottle named, the Rust
# engine inherits the process environment and sets WINEPREFIX from VS8_PREFIX. Bottle `c2scope` (cxbottle --create
# --template win10_64, 01/01/2027) is private to this checkout: never the lab's `labclwine`.
export PATH="/Applications/CrossOver Preview.app/Contents/SharedSupport/CrossOver/bin:/opt/homebrew/opt/rust/bin:/opt/homebrew/opt/llvm/bin:$PATH"
export CX_BOTTLE=c2scope
export VS8_PREFIX="$HOME/Library/Application Support/CrossOver/Bottles/c2scope"
export C2_BUILD=19.16.27030-x86
