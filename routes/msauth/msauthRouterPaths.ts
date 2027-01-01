export const Path = {
    relativeEntry: "/",
    relativeCallback: "/callback",
    root: "msauth",
    get fullRoot() {
        return this.relativeEntry + this.root;
    },
    get fullCallback() {
        return this.fullRoot + this.relativeCallback;
    }
}
